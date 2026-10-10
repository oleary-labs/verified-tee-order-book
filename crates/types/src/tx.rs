use borsh::{BorshDeserialize, BorshSerialize};

use crate::account::RegisterAccount;
use crate::canonical::{Canonical, Error};
use crate::envelope::{AccountOpEnvelope, ChannelEnvelope, Envelope};
use crate::hash::Hash32;
use crate::merkle::{DATA, leaf_hash};
use crate::system::{AdminTx, CustodyTx, Deposit, NotarySetChange, OracleUpdate};

/// Everything that can appear in a batch. Variants may be added at the end
/// without changing existing encodings.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[allow(clippy::large_enum_variant)]
pub enum Tx {
    /// 151 bytes encoded.
    Order(Envelope),
    /// 113 bytes encoded.
    ChannelOrder(ChannelEnvelope),
    AccountOp(AccountOpEnvelope),
    RegisterAccount(RegisterAccount),
    Deposit(Deposit),
    Admin(AdminTx),
    OracleUpdate(OracleUpdate),
    NotarySetChange(NotarySetChange),
    /// Custody-set data: links of the announcement chain (chunk 13).
    Custody(CustodyTx),
}

impl Tx {
    /// The leaf this tx contributes to its batch's `data_root`.
    pub fn leaf_hash(&self) -> Hash32 {
        leaf_hash(DATA, &borsh::to_vec(self).expect("encodable"))
    }
}

impl Canonical for Tx {
    fn validate(&self) -> Result<(), Error> {
        match self {
            Tx::Deposit(d) => d.validate(),
            Tx::NotarySetChange(n) => n.validate(),
            Tx::Custody(c) => c.validate(),
            _ => Ok(()),
        }
    }
}
