//! Per-account client sessions (implementation plan, chunk 8).
//!
//! Private data is pulled over TLS from an attested replica: balances, open
//! orders and fills, only ever for the account that authenticated.
//!
//! 1. **TLS 1.3** with a key the TD generates at boot.
//! 2. **Attestation.** The server's first message carries the TD's boot
//!    evidence (a TDX quote with Intel collateral, or a mock locally). Its
//!    report data binds the TD's output key and this TLS certificate, so the
//!    client checks the evidence against its attestation policy and that it
//!    names the certificate this connection actually used.
//!    The hello also carries the registration of the TD's output key by the
//!    custodians that attested it (and checked its host's provenance), and a
//!    signature by that output key over this connection's exported keying
//!    material. A client that requires a registration then trusts a TD only
//!    as far as the custodians did: a quote forged on some other Xeon can name
//!    a registered output key, but can't sign with it.
//! 3. **Account authentication.** The client signs the session's exported
//!    keying material with the account key, so the proof only works on this
//!    connection: it can't be replayed or relayed.
//! 4. **Queries**, answered only once the replica is caught up.

pub mod proto;
pub mod view;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use crypto::sig::Keypair;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection, StreamOwned};
use types::hash::Domain;
use types::{AccountId, ChainId, PublicKey};

use crate::proto::{Hello, Request, Response, read_msg, write_msg};
use crate::view::QuerySource;

const EXPORTER_LABEL: &[u8] = b"EXPORTER-vtob-session-auth";
const POSSESSION_LABEL: &[u8] = b"EXPORTER-vtob-td-possession";
const SERVER_NAME: &str = "td.vtob.invalid";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The message an account signs to authenticate a session.
pub fn auth_message(chain: &ChainId, account: AccountId, exporter: &[u8; 32]) -> Vec<u8> {
    let mut m = Domain::Attestation.tag().to_vec();
    m.extend_from_slice(b"/session-auth");
    m.extend_from_slice(chain);
    m.extend_from_slice(&account.to_le_bytes());
    m.extend_from_slice(exporter);
    m
}

/// The message a TD's output key signs to prove it serves this connection.
pub fn possession_message(chain: &ChainId, output_key: &PublicKey, exporter: &[u8; 32]) -> Vec<u8> {
    let mut m = Domain::Attestation.tag().to_vec();
    m.extend_from_slice(b"/td-possession");
    m.extend_from_slice(chain);
    m.extend_from_slice(output_key);
    m.extend_from_slice(exporter);
    m
}

/// Checks a hello's registration of an output key (the deployment decides
/// the encoding: a KMS's or custodians' registration).
#[derive(Clone)]
pub struct RegistrationCheck(pub Arc<CheckFn>);

/// `(registration, output_key) -> registered`.
pub type CheckFn = dyn Fn(&[u8], &PublicKey) -> bool + Send + Sync;

impl std::fmt::Debug for RegistrationCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistrationCheck")
    }
}

/// What a client trusts: the chain, the attestation policy (approved
/// measurements, TCB statuses, and for local devnets a mock attestor), the
/// trust roots a TD must have booted with, and whose registrations of TD
/// output keys count.
#[derive(Clone, Debug)]
pub struct Policy {
    pub chain: ChainId,
    pub attestation: attest::Policy,
    /// The digest of the chain, genesis committee and key source this
    /// client trusts: a TD the host configured otherwise is refused.
    pub roots: [u8; 32],
    /// Required in production: without it, a client checks the quote but
    /// not its host's provenance, and a forged quote passes.
    pub registration: Option<RegistrationCheck>,
}

/// A TLS key and self-signed certificate, generated inside the TD at boot.
pub struct TlsKey {
    pub cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl TlsKey {
    pub fn generate() -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 key");
        let params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()]).expect("params");
        let cert = params.self_signed(&kp).expect("self-signed certificate");
        TlsKey {
            cert: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(kp.serialize_der()),
        }
    }
}

/// The TD's TLS identity: its key, the hello with its boot evidence and
/// registration, and the output key that proves possession per connection.
pub struct Identity {
    pub cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pub hello: Hello,
    output: Keypair,
}

impl Identity {
    pub fn new(tls: TlsKey, hello: Hello, output: Keypair) -> Self {
        Identity {
            cert: tls.cert,
            key: tls.key,
            hello,
            output,
        }
    }

    /// A fresh TLS key, with evidence from `quoter` binding it, the output
    /// key and `roots`, and `registration`; for tests and tools (a TD reuses
    /// its boot evidence).
    pub fn attested(
        quoter: &dyn attest::Quoter,
        output: Keypair,
        roots: [u8; 32],
        registration: Vec<u8>,
    ) -> io::Result<Self> {
        let tls = TlsKey::generate();
        let (wrap_key, nonce) = ([0u8; 32], [0u8; 32]);
        let output_key = output.public();
        let rd = attest::td_report_data(&output_key, &tls.cert, &wrap_key, &nonce, &roots);
        let evidence = quoter.evidence(rd)?;
        Ok(Identity::new(
            tls,
            Hello {
                evidence,
                output_key,
                wrap_key,
                nonce,
                roots,
                registration,
                possession: [0; 64],
            },
            output,
        ))
    }
}

/// A session server: one thread per connection.
pub struct Server {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(bind: &str, chain: ChainId, identity: Identity, source: Arc<dyn QuerySource>) -> io::Result<Server> {
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.cert.clone()],
                PrivateKeyDer::Pkcs8(identity.key.clone_key()),
            )
            .map_err(io::Error::other)?;
        let config = Arc::new(config);
        let listener = TcpListener::bind(bind)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let hello = Arc::new(identity.hello);
        let output = Arc::new(identity.output);
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let (config, source, hello, output) = (config.clone(), source.clone(), hello.clone(), output.clone());
                std::thread::spawn(move || {
                    let _ = serve(stream, config, chain, &hello, &output, &*source);
                });
            }
        });
        Ok(Server {
            addr,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wake the accept loop.
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn serve(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    chain: ChainId,
    hello: &Hello,
    output: &Keypair,
    source: &dyn QuerySource,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, stream);
    // Finish the handshake, then prove we hold the output key on this
    // connection.
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    let exporter = tls
        .conn
        .export_keying_material([0u8; 32], POSSESSION_LABEL, None)
        .map_err(io::Error::other)?;
    let mut hello = hello.clone();
    hello.possession = output.sign(&possession_message(&chain, &hello.output_key, &exporter));
    write_msg(&mut tls, &hello)?;
    let mut account: Option<AccountId> = None;
    loop {
        let req: Request = read_msg(&mut tls)?;
        let resp = match (&req, account) {
            (Request::Auth { account: a, sig }, None) => {
                let exporter = tls
                    .conn
                    .export_keying_material([0u8; 32], EXPORTER_LABEL, None)
                    .map_err(io::Error::other)?;
                let ok = source
                    .account_key(*a)
                    .is_some_and(|k| crypto::sig::verify(&k, &auth_message(&chain, *a, &exporter), sig));
                if ok {
                    account = Some(*a);
                    Response::Authenticated
                } else {
                    Response::Denied("bad account signature".into())
                }
            }
            (_, None) => Response::Denied("authenticate first".into()),
            (_, Some(a)) => source.answer(a, &req),
        };
        write_msg(&mut tls, &resp)?;
    }
}

/// Accepts any certificate during the handshake but still checks the
/// handshake signature, so the server proves it holds the certificate's
/// key. Whether that key belongs to an attested TD is checked right after,
/// against the quote.
#[derive(Debug)]
struct DeferToQuote(Arc<CryptoProvider>);

impl ServerCertVerifier for DeferToQuote {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    /// The evidence doesn't verify, names an unapproved measurement, or
    /// isn't bound to this connection's certificate.
    Attestation(attest::Refused),
    NoCertificate,
    /// The TD booted with other trust roots than the client's: the host
    /// configured it with another chain, committee or key source.
    Roots,
    /// The server doesn't hold the output key its evidence names.
    Possession,
    /// The output key isn't registered by anyone the policy trusts.
    Unregistered,
    Denied(String),
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        ClientError::Io(e)
    }
}

/// A client session, authenticated as one account.
pub struct Client {
    tls: StreamOwned<ClientConnection, TcpStream>,
    /// The replica's commitment-signing key, from its attested hello: what
    /// a feed verifier should trust for this replica.
    pub output_key: PublicKey,
}

impl Client {
    pub fn connect(
        addr: SocketAddr,
        policy: &Policy,
        account: AccountId,
        key: &Keypair,
    ) -> Result<Client, ClientError> {
        let p = provider();
        let config = ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ClientError::Io(io::Error::other(e)))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DeferToQuote(p)))
            .with_no_client_auth();
        let name = ServerName::try_from(SERVER_NAME).expect("valid name");
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| ClientError::Io(io::Error::other(e)))?;
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        let mut tls = StreamOwned::new(conn, stream);
        let hello: Hello = read_msg(&mut tls)?;
        let cert = tls
            .conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(ClientError::NoCertificate)?
            .to_vec();
        let rd = attest::td_report_data(&hello.output_key, &cert, &hello.wrap_key, &hello.nonce, &hello.roots);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        // Host provenance is the custodians' check, inherited through the
        // registration below; the client checks the quote itself offline.
        attest::verify_offline(&hello.evidence, &policy.attestation, &rd, now).map_err(ClientError::Attestation)?;
        if hello.roots != policy.roots {
            return Err(ClientError::Roots);
        }
        let proof = tls
            .conn
            .export_keying_material([0u8; 32], POSSESSION_LABEL, None)
            .map_err(|e| ClientError::Io(io::Error::other(e)))?;
        let msg = possession_message(&policy.chain, &hello.output_key, &proof);
        if !crypto::sig::verify(&hello.output_key, &msg, &hello.possession) {
            return Err(ClientError::Possession);
        }
        if let Some(check) = &policy.registration
            && !(check.0)(&hello.registration, &hello.output_key)
        {
            return Err(ClientError::Unregistered);
        }
        let exporter = tls
            .conn
            .export_keying_material([0u8; 32], EXPORTER_LABEL, None)
            .map_err(|e| ClientError::Io(io::Error::other(e)))?;
        let sig = key.sign(&auth_message(&policy.chain, account, &exporter));
        let mut c = Client {
            tls,
            output_key: hello.output_key,
        };
        match c.request(&Request::Auth { account, sig })? {
            Response::Authenticated => Ok(c),
            Response::Denied(why) => Err(ClientError::Denied(why)),
            other => Err(ClientError::Denied(format!("unexpected {other:?}"))),
        }
    }

    pub fn request(&mut self, req: &Request) -> io::Result<Response> {
        write_msg(&mut self.tls, req)?;
        read_msg(&mut self.tls)
    }
}

/// Opens a raw session without authenticating; for tests of the server's
/// refusals.
pub fn connect_unauthenticated(addr: SocketAddr) -> io::Result<(StreamOwned<ClientConnection, TcpStream>, Hello)> {
    let p = provider();
    let config = ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DeferToQuote(p)))
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from(SERVER_NAME).expect("valid name"))
        .map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, TcpStream::connect(addr)?);
    let hello = read_msg(&mut tls)?;
    Ok((tls, hello))
}
