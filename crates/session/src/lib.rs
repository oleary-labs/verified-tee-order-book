//! Per-account client sessions (implementation plan, chunk 8).
//!
//! Private data is pulled over TLS from an attested replica: balances, open
//! orders and fills, only ever for the account that authenticated.
//!
//! 1. **TLS 1.3** with a key the TD generates at boot.
//! 2. **Attestation.** The server's first message is a quote whose report
//!    data is `H(certificate || output key)`. The client checks the quote
//!    against a pinned attestor and a set of approved measurements, and that
//!    it names the certificate this connection actually used. Here the quote
//!    is a mock signed by a test attestor; chunk 9 swaps in a real TDX quote,
//!    and the binding stays the same.
//! 3. **Account authentication.** The client signs the session's exported
//!    keying material with the account key, so the proof only works on this
//!    connection: it can't be replayed or relayed.
//! 4. **Queries**, answered only once the replica is caught up.

pub mod proto;
pub mod view;

use std::collections::BTreeSet;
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
use types::hash::{Domain, Hash32, hash_parts};
use types::{AccountId, ChainId, PublicKey};

use crate::proto::{Hello, MockQuote, Request, Response, read_msg, write_msg};
use crate::view::QuerySource;

const EXPORTER_LABEL: &[u8] = b"EXPORTER-vtob-session-auth";
const SERVER_NAME: &str = "td.vtob.invalid";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// `H(certificate || output key)`: what a quote's report data must be.
pub fn report_data(cert: &[u8], output_key: &PublicKey) -> Hash32 {
    hash_parts(Domain::Attestation, &[cert, output_key])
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

fn quote_message(measurement: &[u8; 48], report_data: &Hash32) -> Vec<u8> {
    let mut m = Domain::Attestation.tag().to_vec();
    m.extend_from_slice(b"/mock-quote");
    m.extend_from_slice(measurement);
    m.extend_from_slice(report_data);
    m
}

/// Stands in for the TDX quoting enclave and Intel's collateral: signs
/// `(measurement, report data)`. Test-only.
pub struct MockAttestor {
    key: Keypair,
}

impl MockAttestor {
    pub fn new(seed: [u8; 32]) -> Self {
        MockAttestor {
            key: Keypair::from_seed(seed),
        }
    }

    pub fn public(&self) -> PublicKey {
        self.key.public()
    }

    pub fn quote(&self, measurement: [u8; 48], report_data: Hash32) -> MockQuote {
        MockQuote {
            measurement,
            report_data,
            sig: self.key.sign(&quote_message(&measurement, &report_data)),
        }
    }
}

/// What a client trusts: the attestor and the approved measurements.
#[derive(Clone, Debug)]
pub struct Policy {
    pub chain: ChainId,
    pub attestor: PublicKey,
    pub measurements: BTreeSet<[u8; 48]>,
}

/// The TD's TLS identity, generated at boot.
pub struct Identity {
    pub cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    pub hello: Hello,
}

impl Identity {
    /// A fresh Ed25519 TLS key and self-signed certificate, with a quote
    /// binding them to the replica's output key and measurement.
    pub fn generate(attestor: &MockAttestor, measurement: [u8; 48], output_key: PublicKey) -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("ed25519 key");
        let params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()]).expect("params");
        let cert = params.self_signed(&kp).expect("self-signed certificate");
        let cert = cert.der().clone();
        let quote = attestor.quote(measurement, report_data(&cert, &output_key));
        Identity {
            key: PrivatePkcs8KeyDer::from(kp.serialize_der()),
            cert,
            hello: Hello { quote, output_key },
        }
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
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let (config, source, hello) = (config.clone(), source.clone(), hello.clone());
                std::thread::spawn(move || {
                    let _ = serve(stream, config, chain, &hello, &*source);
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
    source: &dyn QuerySource,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(conn, stream);
    write_msg(&mut tls, hello)?;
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
    /// The quote doesn't verify, names an unapproved measurement, or isn't
    /// bound to this connection's certificate.
    Attestation(&'static str),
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
            .ok_or(ClientError::Attestation("no certificate"))?
            .to_vec();
        let q = &hello.quote;
        if !crypto::sig::verify(&policy.attestor, &quote_message(&q.measurement, &q.report_data), &q.sig) {
            return Err(ClientError::Attestation("quote signature"));
        }
        if !policy.measurements.contains(&q.measurement) {
            return Err(ClientError::Attestation("measurement not approved"));
        }
        if q.report_data != report_data(&cert, &hello.output_key) {
            return Err(ClientError::Attestation("quote not bound to this connection"));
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
