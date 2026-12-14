// Per-method shims over the TA.
//
// Each method mirrors one IKeyMintDevice / IKeyMintOperation call: it builds the
// kmr_wire request, runs it through the TA, and returns the typed response. Blob
// arguments coming from keystore2 have our marker stripped before they reach the
// TA; blobs we hand back get the marker applied so later operations route here.

use crate::{as_array, device, mark_blob, strip_marker, OpError, Ta};
use kmr_common::crypto::Sha256;
use kmr_crypto_boring::sha256::BoringSha256;
use kmr_wire::keymint::{
    AttestationKey, DateTime, ErrorCode, HardwareAuthToken, KeyCharacteristics, KeyCreationResult,
    KeyFormat, KeyParam, KeyPurpose, Tag,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Clone, Copy)]
struct BootBlobUse {
    max_uses: Option<u32>,
    used: u64,
}

// Process-wide MAX_USES_PER_BOOT ledger shared across every TA instance for the
// lifetime of this boot, so config commits, fallback routing, or key upgrades
// can never reset a key's per-boot operation counter.
static BOOT_USE_COUNTS: Mutex<BTreeMap<[u8; 32], BootBlobUse>> = Mutex::new(BTreeMap::new());

fn blob_digest(stripped_blob: &[u8]) -> Result<[u8; 32], OpError> {
    BoringSha256.hash(stripped_blob).map_err(|e| OpError {
        code: ErrorCode::UnknownError as i32,
        msg: alloc::format!("sha256 failed: {e:?}"),
    })
}
use kmr_wire::secureclock::TimeStampToken;
use kmr_wire::{
    cbor, read_to_value, AbortRequest, AbortResponse, AsCborValue, BeginRequest, BeginResponse,
    Code, DeleteKeyRequest, DeleteKeyResponse, EarlyBootEndedRequest, EarlyBootEndedResponse,
    FinishRequest, FinishResponse, GenerateKeyRequest, GenerateKeyResponse,
    GetKeyCharacteristicsRequest, GetKeyCharacteristicsResponse, ImportKeyRequest, ImportKeyResponse,
    InternalBeginResult, KeyMintOperation, SetAdditionalAttestationInfoRequest,
    SetAdditionalAttestationInfoResponse, UpdateAadRequest, UpdateAadResponse, UpdateRequest,
    UpdateResponse, UpgradeKeyRequest, UpgradeKeyResponse,
};

/// KeyMint `ErrorCode::UnknownError`, used for local (non-TA) failures.
const ERR_UNKNOWN: i32 = -1000;

impl Ta {
    /// Encode `req`, run it through the TA, and decode the typed response.
    ///
    /// Mirrors kmr-hal's channel framing: the request is `[opcode, req]` and the
    /// reply is `[error_code, [[op_type, rsp]]]`.
    fn perform<Req, Rsp>(&mut self, req: Req) -> Result<Rsp, OpError>
    where
        Req: AsCborValue + Code<KeyMintOperation>,
        Rsp: AsCborValue + Code<KeyMintOperation>,
    {
        let local = |m: String| OpError { code: ERR_UNKNOWN, msg: m };

        let req_arr = cbor::value::Value::Array(vec![
            <Req>::CODE.to_cbor_value().map_err(|e| local(format!("{e:?}")))?,
            req.to_cbor_value().map_err(|e| local(format!("{e:?}")))?,
        ]);
        let mut req_data = Vec::new();
        cbor::ser::into_writer(&req_arr, &mut req_data).map_err(|e| local(format!("encode: {e:?}")))?;

        let rsp = self.inner.process(&req_data);

        let mut top = as_array(read_to_value(&rsp).map_err(|e| local(format!("{e:?}")))?, 2)
            .map_err(&local)?;
        let opt_response = top.remove(1);
        let error_code = i32::from_cbor_value(top.remove(0)).map_err(|e| local(format!("{e:?}")))?;
        if error_code != 0 {
            return Err(OpError { code: error_code, msg: format!("TA error {error_code}") });
        }
        let mut one = as_array(opt_response, 1).map_err(&local)?;
        let mut inner = as_array(one.remove(0), 2).map_err(&local)?;
        let resp_value = inner.remove(1);
        let op_type =
            KeyMintOperation::from_cbor_value(inner.remove(0)).map_err(|e| local(format!("{e:?}")))?;
        if op_type != <Rsp>::CODE {
            return Err(local(format!("unexpected op_type {op_type:?}")));
        }
        Rsp::from_cbor_value(resp_value).map_err(|e| local(format!("{e:?}")))
    }

    /// generateKey. The returned key blob carries our marker. This TA instance is fixed at one
    /// security level, so the record's `attestationSecurityLevel` and version come from the instance
    /// the request was routed to — no per-request override.
    pub fn generate_key(
        &mut self,
        mut key_params: Vec<KeyParam>,
        attestation_key: Option<AttestationKey>,
    ) -> Result<KeyCreationResult, OpError> {
        log::info!(
            "teesim_km: generate_key: {} param(s), security_level={:?}, attest_key={}",
            key_params.len(),
            self.inner.security_level(),
            attestation_key.is_some()
        );
        ensure_creation_datetime(&mut key_params);
        let resp: Result<GenerateKeyResponse, OpError> =
            self.perform(GenerateKeyRequest { key_params, attestation_key });
        let ret = resp?.ret;
        crate::resign::log_chain("teesim_km: generate_key result", &ret.certificate_chain);
        Ok(marked_result(ret))
    }

    /// importKey. The returned key blob carries our marker. As with `generate_key`, the attestation
    /// level and version follow this fixed-level TA instance.
    pub fn import_key(
        &mut self,
        mut key_params: Vec<KeyParam>,
        key_format: KeyFormat,
        key_data: Vec<u8>,
        attestation_key: Option<AttestationKey>,
    ) -> Result<KeyCreationResult, OpError> {
        log::info!(
            "teesim_km: import_key: {} param(s), format={:?}, {} key bytes, security_level={:?}, attest_key={}",
            key_params.len(),
            key_format,
            key_data.len(),
            self.inner.security_level(),
            attestation_key.is_some()
        );
        ensure_creation_datetime(&mut key_params);
        let resp: Result<ImportKeyResponse, OpError> =
            self.perform(ImportKeyRequest { key_params, key_format, key_data, attestation_key });
        let ret = resp?.ret;
        crate::resign::log_chain("teesim_km: import_key result", &ret.certificate_chain);
        Ok(marked_result(ret))
    }

    /// begin. `key_blob` is a marked blob; the marker is stripped before use.
    pub fn begin(
        &mut self,
        purpose: KeyPurpose,
        key_blob: &[u8],
        params: Vec<KeyParam>,
        auth_token: Option<HardwareAuthToken>,
    ) -> Result<InternalBeginResult, OpError> {
        log::info!(
            "teesim_km: begin: purpose={:?}, blob_len={}, {} param(s)",
            purpose,
            key_blob.len(),
            params.len()
        );
        let stripped = strip_marker(key_blob);
        let digest = blob_digest(stripped)?;
        let already_known = {
            let guard = BOOT_USE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(&digest) {
                if let Some(max_uses) = entry.max_uses {
                    if entry.used >= u64::from(max_uses) {
                        return Err(OpError {
                            code: ErrorCode::KeyMaxOpsExceeded as i32,
                            msg: "max uses per boot exceeded".into(),
                        });
                    }
                }
                true
            } else {
                false
            }
        };

        let mut app_id = Vec::new();
        let mut app_data = Vec::new();
        if !already_known {
            for p in &params {
                match p {
                    KeyParam::ApplicationId(b) => app_id = b.clone(),
                    KeyParam::ApplicationData(b) => app_data = b.clone(),
                    _ => {}
                }
            }
        }

        let resp: BeginResponse = self.perform(BeginRequest {
            purpose,
            key_blob: stripped.to_vec(),
            params,
            auth_token,
        })?;

        if already_known {
            let mut guard = BOOT_USE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get_mut(&digest) {
                entry.used = entry.used.saturating_add(1);
            }
        } else {
            let mut discovered_max: Option<u32> = None;
            if let Ok(chars_resp) = self.perform::<_, GetKeyCharacteristicsResponse>(
                GetKeyCharacteristicsRequest {
                    key_blob: stripped.to_vec(),
                    app_id,
                    app_data,
                },
            ) {
                for kc in &chars_resp.ret {
                    for auth in &kc.authorizations {
                        if let KeyParam::MaxUsesPerBoot(m) = auth {
                            discovered_max = Some(match discovered_max {
                                Some(cur) => cur.min(*m),
                                None => *m,
                            });
                        }
                    }
                }
            }
            let mut guard = BOOT_USE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entry(digest).or_insert(BootBlobUse {
                max_uses: discovered_max,
                used: 0,
            });
            if entry.max_uses.is_none() {
                entry.max_uses = discovered_max;
            }
            if let Some(max_uses) = entry.max_uses {
                if entry.used >= u64::from(max_uses) {
                    let _ = self.perform::<_, AbortResponse>(AbortRequest {
                        op_handle: resp.ret.op_handle,
                    });
                    return Err(OpError {
                        code: ErrorCode::KeyMaxOpsExceeded as i32,
                        msg: "max uses per boot exceeded".into(),
                    });
                }
            }
            entry.used = entry.used.saturating_add(1);
        }

        Ok(resp.ret)
    }

    /// update on an in-progress operation.
    pub fn update(
        &mut self,
        op_handle: i64,
        input: Vec<u8>,
        auth_token: Option<HardwareAuthToken>,
        timestamp_token: Option<TimeStampToken>,
    ) -> Result<Vec<u8>, OpError> {
        let resp: UpdateResponse =
            self.perform(UpdateRequest { op_handle, input, auth_token, timestamp_token })?;
        Ok(resp.ret)
    }

    /// updateAad on an in-progress operation.
    pub fn update_aad(
        &mut self,
        op_handle: i64,
        input: Vec<u8>,
        auth_token: Option<HardwareAuthToken>,
        timestamp_token: Option<TimeStampToken>,
    ) -> Result<(), OpError> {
        let _: UpdateAadResponse =
            self.perform(UpdateAadRequest { op_handle, input, auth_token, timestamp_token })?;
        Ok(())
    }

    /// finish an operation.
    pub fn finish(
        &mut self,
        op_handle: i64,
        input: Option<Vec<u8>>,
        signature: Option<Vec<u8>>,
        auth_token: Option<HardwareAuthToken>,
        timestamp_token: Option<TimeStampToken>,
        confirmation_token: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, OpError> {
        log::info!(
            "teesim_km: finish: op={}, input={} bytes, signature={} bytes",
            op_handle,
            input.as_ref().map_or(0, |v| v.len()),
            signature.as_ref().map_or(0, |v| v.len())
        );
        let resp: FinishResponse = self.perform(FinishRequest {
            op_handle,
            input,
            signature,
            auth_token,
            timestamp_token,
            confirmation_token,
        })?;
        Ok(resp.ret)
    }

    /// abort an operation.
    pub fn abort(&mut self, op_handle: i64) -> Result<(), OpError> {
        let _: AbortResponse = self.perform(AbortRequest { op_handle })?;
        Ok(())
    }

    /// earlyBootEnded: latch the end of early boot so our EARLY_BOOT_ONLY keys stop working, matching
    /// the transition keystore2 signals to the real HAL.
    pub fn early_boot_ended(&mut self) -> Result<(), OpError> {
        log::info!("teesim_km: early_boot_ended");
        let _: EarlyBootEndedResponse = self.perform(EarlyBootEndedRequest {})?;
        Ok(())
    }

    /// setAdditionalAttestationInfo: record info (e.g. MODULE_HASH) that keys attested by this TA must
    /// carry, so our attestations match what keystore2 pushes to the real HAL.
    pub fn set_additional_attestation_info(
        &mut self,
        info: Vec<KeyParam>,
    ) -> Result<(), OpError> {
        log::info!("teesim_km: set_additional_attestation_info: {} param(s)", info.len());
        let _: SetAdditionalAttestationInfoResponse =
            self.perform(SetAdditionalAttestationInfoRequest { info })?;
        Ok(())
    }

    /// deleteKey. `key_blob` is a marked blob.
    pub fn delete_key(&mut self, key_blob: &[u8]) -> Result<(), OpError> {
        log::info!("teesim_km: delete_key: blob_len={}", key_blob.len());
        let _: DeleteKeyResponse =
            self.perform(DeleteKeyRequest { key_blob: strip_marker(key_blob).to_vec() })?;
        Ok(())
    }

    /// upgradeKey. Consumes a marked blob and returns a freshly marked one.
    pub fn upgrade_key(
        &mut self,
        key_blob: &[u8],
        upgrade_params: Vec<KeyParam>,
    ) -> Result<Vec<u8>, OpError> {
        log::info!(
            "teesim_km: upgrade_key: blob_len={}, {} param(s)",
            key_blob.len(),
            upgrade_params.len()
        );
        let stripped = strip_marker(key_blob);
        let old_digest = blob_digest(stripped)?;
        let resp: UpgradeKeyResponse = self.perform(UpgradeKeyRequest {
            key_blob_to_upgrade: stripped.to_vec(),
            upgrade_params,
        })?;
        let new_digest = blob_digest(&resp.ret)?;
        {
            let mut guard = BOOT_USE_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old_entry) = guard.get(&old_digest).copied() {
                let target = guard.entry(new_digest).or_insert(old_entry);
                target.used = target.used.max(old_entry.used);
                if target.max_uses.is_none() {
                    target.max_uses = old_entry.max_uses;
                }
            }
        }
        Ok(mark_blob(&resp.ret))
    }

    /// getKeyCharacteristics. `key_blob` is a marked blob.
    pub fn get_key_characteristics(
        &mut self,
        key_blob: &[u8],
        app_id: Vec<u8>,
        app_data: Vec<u8>,
    ) -> Result<Vec<KeyCharacteristics>, OpError> {
        log::info!("teesim_km: get_key_characteristics: blob_len={}", key_blob.len());
        let resp: GetKeyCharacteristicsResponse = self.perform(GetKeyCharacteristicsRequest {
            key_blob: strip_marker(key_blob).to_vec(),
            app_id,
            app_data,
        })?;
        Ok(resp.ret)
    }
}

/// Stamp `Tag::CREATION_DATETIME` into the parameters when keystore2 has not already done so.
///
/// On a genuine KeyMint device keystore2 always adds this tag before generateKey/importKey
/// (`add_required_parameters`, gated on `hw_info.versionNumber >= 100`), and the reference TA both
/// records it in the software-enforced attestation list and requires it whenever `INCLUDE_UNIQUE_ID`
/// is set (unique-id derivation folds in the creation time). This device's KeyMaster 4.0 HAL is
/// exposed to keystore2 through an emulation wrapper that reports version 40, so keystore2 skips the
/// tag entirely: unique-id requests (Google Wallet / device-ID attestation) then fail with
/// `INVALID_ARGUMENT`, and even ordinary attestations omit `creationDateTime` that a real device
/// would carry. Adding it here reproduces the value keystore2 would have supplied.
///
/// Left untouched if the tag is already present, so a genuine KeyMint backend's value always wins.
fn ensure_creation_datetime(params: &mut Vec<KeyParam>) {
    if params.iter().any(|p| p.tag() == Tag::CreationDatetime) {
        return;
    }
    let ms_since_epoch = device::realtime_ms_since_epoch();
    log::info!("teesim_km: adding CreationDatetime={ms_since_epoch} (keystore2 omitted it)");
    params.push(KeyParam::CreationDatetime(DateTime { ms_since_epoch }));
}

/// Apply our marker to the key blob inside a creation result.
fn marked_result(mut r: KeyCreationResult) -> KeyCreationResult {
    r.key_blob = mark_blob(&r.key_blob);
    r
}
