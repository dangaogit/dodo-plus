//! One dynamic engine for the lifetime of capture, including Holding.
use super::{check, executable, wide};
use std::{
    io,
    net::Ipv4Addr,
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

const LAN_PERMIT: u8 = 7;
const SUBLAYER: GUID = GUID::from_u128(0x0d0d0a77_12b8_47aa_8001_aa0d0d0a7722);
type Condition = FWPM_FILTER_CONDITION0;
type Value = FWP_CONDITION_VALUE0_0;
fn eq(key: GUID, kind: FWP_DATA_TYPE, value: Value) -> Condition {
    Condition {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}
fn port(n: u16) -> Condition {
    eq(
        FWPM_CONDITION_IP_REMOTE_PORT,
        FWP_UINT16,
        Value { uint16: n },
    )
}
fn protocol(n: u8) -> Condition {
    eq(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: n })
}
struct App(*mut FWP_BYTE_BLOB);
impl Drop for App {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) }
    }
}

pub(super) struct Engine {
    handle: HANDLE,
    luid: u64,
    policy: (Ipv4Addr, bool, bool),
    mutable_ids: Vec<u64>,
}
// All operations on the engine are serialized by the provider mutex.
unsafe impl Send for Engine {}
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}
impl Engine {
    pub fn open(luid: u64, peer: Ipv4Addr, ipv6: bool, lan: bool) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 3000,
            ..Default::default()
        };
        let mut handle = null_mut();
        unsafe {
            check(FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &session,
                &mut handle,
            ))?;
        }
        let mut engine = Self {
            handle,
            luid,
            policy: (peer, ipv6, lan),
            mutable_ids: vec![],
        };
        engine.transaction(|e| {
            let mut name = wide("DodoPlusWfpSublayer");
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: name.as_mut_ptr(),
                    description: null_mut(),
                },
                weight: 0xf000,
                ..Default::default()
            };
            let mut blob = null_mut();
            unsafe {
                check(FwpmSubLayerAdd0(handle, &sub, null_mut()))?;
                check(FwpmGetAppIdFromFileName0(
                    wide(executable()?).as_ptr(),
                    &mut blob,
                ))?;
            }
            let app = App(blob);
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                e.add(
                    layer,
                    1,
                    &mut [eq(
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_BYTE_BLOB_TYPE,
                        Value { byteBlob: app.0 },
                    )],
                )?;
                let mut local = eq(
                    FWPM_CONDITION_FLAGS,
                    FWP_UINT32,
                    Value {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                );
                local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                e.add(layer, 2, &mut [local])?;
                for n in [53, 853] {
                    for proto in [6, 17] {
                        e.add(layer, 5, &mut [protocol(proto), port(n)])?;
                    }
                }
            }
            e.add(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                3,
                &mut [
                    protocol(17),
                    eq(
                        FWPM_CONDITION_IP_LOCAL_PORT,
                        FWP_UINT16,
                        Value { uint16: 68 },
                    ),
                    port(67),
                ],
            )?;
            e.mutable_ids = e.add_policy(peer, ipv6, lan)?;
            Ok(())
        })?;
        Ok(engine)
    }
    fn transaction<T>(&mut self, f: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        unsafe {
            check(FwpmTransactionBegin0(self.handle, 0))?;
        }
        let result = f(self).and_then(|v| unsafe {
            check(FwpmTransactionCommit0(self.handle))?;
            Ok(v)
        });
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(self.handle);
            }
        }
        result
    }
    pub fn update(&mut self, peer: Ipv4Addr, ipv6: bool, lan: bool) -> io::Result<()> {
        if self.policy == (peer, ipv6, lan) {
            return Ok(());
        }
        self.mutable_ids = self.transaction(|e| {
            for &id in &e.mutable_ids {
                unsafe {
                    check(FwpmFilterDeleteById0(e.handle, id))?;
                }
            }
            e.add_policy(peer, ipv6, lan)
        })?;
        self.policy = (peer, ipv6, lan);
        Ok(())
    }

    fn add_policy(&self, peer: Ipv4Addr, ipv6: bool, lan: bool) -> io::Result<Vec<u64>> {
        let mut ids = vec![];
        let mut luid = self.luid;
        for proto in [6, 17] {
            ids.push(self.add(
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                4,
                &mut [
                    protocol(proto),
                    port(53),
                    eq(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_UINT64,
                        Value { uint64: &mut luid },
                    ),
                    eq(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_UINT32,
                        Value {
                            uint32: u32::from(peer),
                        },
                    ),
                ],
            )?);
        }
        if ipv6 {
            if lan {
                for (first, second, prefix) in [(0xfe, 0x80, 10), (0xfc, 0, 7)] {
                    let mut mask = FWP_V6_ADDR_AND_MASK {
                        addr: [0; 16],
                        prefixLength: prefix,
                    };
                    mask.addr[..2].copy_from_slice(&[first, second]);
                    ids.push(self.add(
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        LAN_PERMIT,
                        &mut [eq(
                            FWPM_CONDITION_IP_REMOTE_ADDRESS,
                            FWP_V6_ADDR_MASK,
                            Value {
                                v6AddrMask: &mut mask,
                            },
                        )],
                    )?);
                }
            }
            ids.push(self.add(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 6, &mut [])?);
        }
        Ok(ids)
    }
    fn add(&self, layer: GUID, rule: u8, conditions: &mut [Condition]) -> io::Result<u64> {
        let mut name = wide(format!("DodoPlus W{rule}"));
        let mut f = FWPM_FILTER0 {
            layerKey: layer,
            subLayerKey: SUBLAYER,
            numFilterConditions: conditions.len() as _,
            filterCondition: if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            ..Default::default()
        };
        f.displayData.name = name.as_mut_ptr();
        f.action.r#type = if rule <= 4 || rule == LAN_PERMIT {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        // FWP_UINT8 selects one of 16 disjoint weight ranges.
        f.weight.r#type = FWP_UINT8;
        // DNS deny (11) outranks LAN permit (10), then global IPv6 deny (9).
        f.weight.Anonymous.uint8 = match rule {
            LAN_PERMIT => 10,
            6 => 9,
            _ => 16 - rule,
        };
        let mut id = 0;
        unsafe {
            check(FwpmFilterAdd0(self.handle, &f, null_mut(), &mut id))?;
        }
        Ok(id)
    }
}

#[test]
fn ale_port_and_protocol_use_host_order_and_correct_width() {
    for p in [53, 853] {
        let value = port(p).conditionValue;
        assert_eq!(value.r#type, FWP_UINT16);
        assert_eq!(unsafe { value.Anonymous.uint16 }, p);
    }
    assert_eq!(protocol(17).conditionValue.r#type, FWP_UINT8);
}
