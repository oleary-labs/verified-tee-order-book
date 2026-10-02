//! Client SDK: signed, encrypted transactions.

use hpke::rand_core::CryptoRng;
use types::account::{AccountOp, AccountOpBody, RegisterAccount};
use types::order::{ChannelOrder, Order, OrderBody, SignedOrder};
use types::system::{AdminAction, AdminTx, Attestation, Deposit};
use types::tx::Tx;
use types::{AccountId, ChainId, ChannelId};

use crate::envelope::{AccountOpSender, EpochPublic, seal_order};
use crate::sig::Keypair;

/// A registration for a new account key, with proof of possession.
pub fn register(chain: &ChainId, key: &Keypair) -> Tx {
    let mut r = RegisterAccount {
        pubkey: key.public(),
        possession: [0; 64],
    };
    r.possession = key.sign(&r.possession_message(chain));
    Tx::RegisterAccount(r)
}

/// A trading account: its key and its next nonce.
pub struct Account {
    pub id: AccountId,
    pub key: Keypair,
    pub next_nonce: u64,
}

impl Account {
    pub fn new(id: AccountId, key: Keypair) -> Self {
        Account { id, key, next_nonce: 1 }
    }

    pub fn signed_order(&self, nonce: u64, expiry_height: u32, body: OrderBody, chain: &ChainId) -> SignedOrder {
        let order = Order {
            account: self.id,
            nonce,
            expiry_height,
            body,
        };
        SignedOrder {
            order,
            sig: self.key.sign(&order.signing_message(chain)),
        }
    }

    /// An order on the per-order HPKE path, using the next nonce.
    pub fn order(
        &mut self,
        chain: &ChainId,
        epoch: &EpochPublic,
        expiry: u32,
        body: OrderBody,
        rng: &mut impl CryptoRng,
    ) -> Tx {
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        Tx::Order(seal_order(
            chain,
            epoch,
            &self.signed_order(nonce, expiry, body, chain),
            rng,
        ))
    }

    /// An account operation. For `OpenChannel`, also returns the channel key.
    /// For `RotateKey`, `new_key` must be given; it signs possession.
    pub fn account_op(
        &mut self,
        chain: &ChainId,
        epoch: &EpochPublic,
        body: AccountOpBody,
        new_key: Option<&Keypair>,
        rng: &mut impl CryptoRng,
    ) -> (Tx, [u8; 32]) {
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        let sender = AccountOpSender::new(chain, epoch, rng);
        let mut op = AccountOp {
            account: self.id,
            nonce,
            body,
            sig: [0; 64],
        };
        if let (AccountOpBody::RotateKey { new_pubkey, .. }, Some(k)) = (body, new_key) {
            let msg = op.rotate_possession_message(chain).expect("rotate");
            op.body = AccountOpBody::RotateKey {
                new_pubkey,
                possession: k.sign(&msg),
            };
        }
        op.sig = self.key.sign(&op.signing_message(chain, sender.key_epoch, &sender.enc));
        let channel_key = sender.channel_key();
        (Tx::AccountOp(sender.seal(&op)), channel_key)
    }
}

/// The client side of an open order channel.
pub struct OrderChannel {
    pub id: ChannelId,
    pub key: [u8; 32],
    pub next_seq: u32,
}

impl OrderChannel {
    pub fn new(id: ChannelId, key: [u8; 32]) -> Self {
        OrderChannel { id, key, next_seq: 1 }
    }

    pub fn order(&mut self, chain: &ChainId, account_key: &Keypair, expiry: u32, body: OrderBody) -> Tx {
        let seq = self.next_seq;
        self.next_seq += 1;
        let mut o = ChannelOrder {
            expiry_height: expiry,
            body,
            sig: [0; 64],
        };
        o.sig = account_key.sign(&o.signing_message(chain, self.id, seq));
        Tx::ChannelOrder(crate::channel::seal(&self.key, chain, self.id, seq, &o))
    }
}

/// A deposit signed by attestors `(index, key)`.
pub fn deposit(
    chain: &ChainId,
    attestors: &[(u16, &Keypair)],
    account: AccountId,
    asset: u16,
    amount: u64,
    deposit_id: u64,
) -> Tx {
    let mut d = Deposit {
        account,
        asset,
        amount,
        deposit_id,
        attestations: vec![],
    };
    let msg = d.signing_message(chain);
    d.attestations = attestors
        .iter()
        .map(|(i, k)| Attestation {
            attestor: *i,
            sig: k.sign(&msg),
        })
        .collect();
    Tx::Deposit(d)
}

pub fn admin(chain: &ChainId, key: &Keypair, seq: u64, action: AdminAction) -> Tx {
    let mut a = AdminTx {
        seq,
        action,
        sig: [0; 64],
    };
    a.sig = key.sign(&a.signing_message(chain));
    Tx::Admin(a)
}
