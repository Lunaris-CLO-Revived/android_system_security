use std::borrow::Cow;
use std::sync::Mutex;

use crate::key_parameter::{KeyParameter as KsKeyParam, KeyParameterValue as KsKeyParamValue};
use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    BeginResult::BeginResult, Digest::Digest, ErrorCode::ErrorCode,
    HardwareAuthToken::HardwareAuthToken, IKeyMintOperation::BnKeyMintOperation,
    IKeyMintOperation::IKeyMintOperation, KeyParameter::KeyParameter,
    KeyParameterValue::KeyParameterValue, KeyPurpose::KeyPurpose, PaddingMode::PaddingMode,
    Tag::Tag,
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use binder::{BinderFeatures, Status};

use openssl::ecdsa::EcdsaSig;
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use rand::random;

const SW_KEY_MARKER: &[u8] = b"TSSWKEY1";
const MAX_SW_OP_BYTES: usize = 1024 * 1024;

pub(crate) fn encode_software_key_blob(pkcs8: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(SW_KEY_MARKER.len() + pkcs8.len());
    blob.extend_from_slice(SW_KEY_MARKER);
    blob.extend_from_slice(pkcs8);
    blob
}

pub(crate) fn is_software_key_blob(blob: &[u8]) -> bool {
    decode_software_key_blob(blob).is_some()
}

fn decode_software_key_blob(blob: &[u8]) -> Option<&[u8]> {
    blob.strip_prefix(SW_KEY_MARKER).filter(|rest| !rest.is_empty())
}

struct SwOpState {
    pkey: Option<PKey<Private>>,
    purpose: KeyPurpose,
    digest: Option<MessageDigest>,
    padding: Padding,
    mgf1_digest: MessageDigest,
    buf: Vec<u8>,
    finished: bool,
}

impl SwOpState {
    fn clear_sensitive(&mut self) {
        self.pkey = None;
        self.buf.fill(0);
        self.buf.clear();
    }
}

impl Drop for SwOpState {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

struct SwKeyMintOperation {
    state: Mutex<SwOpState>,
}

impl binder::Interface for SwKeyMintOperation {}

fn km_status(code: ErrorCode) -> Status {
    Status::new_service_specific_error(code.0, None)
}

impl IKeyMintOperation for SwKeyMintOperation {
    fn updateAad(
        &self,
        _input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<()> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.finished {
            return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        Ok(())
    }

    fn update(
        &self,
        input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.finished {
            return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        if st.buf.len().saturating_add(input.len()) > MAX_SW_OP_BYTES {
            st.finished = true;
            st.clear_sensitive();
            return Err(km_status(ErrorCode::INVALID_INPUT_LENGTH));
        }
        st.buf.extend_from_slice(input);
        Ok(Vec::new())
    }

    fn finish(
        &self,
        input: Option<&[u8]>,
        signature: Option<&[u8]>,
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
        _confirmation_token: Option<&[u8]>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.finished {
            return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        st.finished = true;
        let pkey = match st.pkey.take() {
            Some(pkey) => pkey,
            None => {
                st.clear_sensitive();
                return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
            }
        };
        let data: Cow<'_, [u8]> = match input {
            Some(extra) if st.buf.is_empty() => {
                if extra.len() > MAX_SW_OP_BYTES {
                    return Err(km_status(ErrorCode::INVALID_INPUT_LENGTH));
                }
                Cow::Borrowed(extra)
            }
            Some(extra) => {
                if st.buf.len().saturating_add(extra.len()) > MAX_SW_OP_BYTES {
                    st.clear_sensitive();
                    return Err(km_status(ErrorCode::INVALID_INPUT_LENGTH));
                }
                st.buf.extend_from_slice(extra);
                Cow::Owned(std::mem::take(&mut st.buf))
            }
            None => Cow::Owned(std::mem::take(&mut st.buf)),
        };
        let purpose = st.purpose;
        let digest = st.digest;
        let padding = st.padding;
        let mgf1_digest = st.mgf1_digest;
        drop(st);

        let result = match purpose {
            KeyPurpose::SIGN => sw_sign(&pkey, digest, padding, &data),
            KeyPurpose::VERIFY => match signature {
                Some(sig) => match sw_verify(&pkey, digest, padding, &data, sig) {
                    Ok(true) => Ok(Vec::new()),
                    Ok(false) => Err(ErrorCode::VERIFICATION_FAILED),
                    Err(e) => Err(e),
                },
                None => Err(ErrorCode::INVALID_ARGUMENT),
            },
            KeyPurpose::ENCRYPT => sw_rsa_crypt(&pkey, true, padding, digest, mgf1_digest, &data),
            KeyPurpose::DECRYPT => sw_rsa_crypt(&pkey, false, padding, digest, mgf1_digest, &data),
            _ => Err(ErrorCode::UNSUPPORTED_PURPOSE),
        };

        if let Cow::Owned(mut owned) = data {
            owned.fill(0);
        }
        drop(pkey);
        result.map_err(km_status)
    }

    fn abort(&self) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.finished = true;
        st.clear_sensitive();
        Ok(())
    }
}

fn pkey_from_pkcs8(pkcs8: &[u8]) -> Result<PKey<Private>, ErrorCode> {
    PKey::private_key_from_pkcs8(pkcs8).map_err(|_| ErrorCode::INVALID_KEY_BLOB)
}

fn is_rsa(pkey: &PKey<Private>) -> bool {
    pkey.id() == Id::RSA || pkey.id() == Id::RSA_PSS
}

fn message_digest(d: Digest) -> Result<Option<MessageDigest>, ErrorCode> {
    Ok(match d {
        Digest::NONE => None,
        Digest::MD5 => Some(MessageDigest::md5()),
        Digest::SHA1 => Some(MessageDigest::sha1()),
        Digest::SHA_2_224 => Some(MessageDigest::sha224()),
        Digest::SHA_2_256 => Some(MessageDigest::sha256()),
        Digest::SHA_2_384 => Some(MessageDigest::sha384()),
        Digest::SHA_2_512 => Some(MessageDigest::sha512()),
        _ => return Err(ErrorCode::UNSUPPORTED_DIGEST),
    })
}

fn sign_padding(p: PaddingMode) -> Result<Padding, ErrorCode> {
    match p {
        PaddingMode::NONE => Ok(Padding::NONE),
        PaddingMode::RSA_PKCS1_1_5_SIGN => Ok(Padding::PKCS1),
        PaddingMode::RSA_PSS => Ok(Padding::PKCS1_PSS),
        _ => Err(ErrorCode::UNSUPPORTED_PADDING_MODE),
    }
}

fn crypt_padding(p: PaddingMode) -> Result<Padding, ErrorCode> {
    match p {
        PaddingMode::NONE => Ok(Padding::NONE),
        PaddingMode::RSA_PKCS1_1_5_ENCRYPT => Ok(Padding::PKCS1),
        PaddingMode::RSA_OAEP => Ok(Padding::PKCS1_OAEP),
        _ => Err(ErrorCode::UNSUPPORTED_PADDING_MODE),
    }
}

fn sw_sign(
    pkey: &PKey<Private>,
    digest: Option<MessageDigest>,
    pad: Padding,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let md = match digest {
        Some(m) => m,
        None => return sw_sign_no_digest(pkey, pad, data),
    };
    let mut signer = Signer::new(md, pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
    if is_rsa(pkey) {
        signer.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_PSS {
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            signer.set_rsa_mgf1_md(md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
    }
    signer.sign_oneshot_to_vec(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)
}

fn sw_sign_no_digest(
    pkey: &PKey<Private>,
    pad: Padding,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if is_rsa(pkey) {
        if pad == Padding::PKCS1_PSS {
            return Err(ErrorCode::UNSUPPORTED_DIGEST);
        }
        let rsa = pkey.rsa().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; rsa.size() as usize];
        let n = rsa.private_encrypt(data, &mut out, pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    } else {
        let ec = pkey.ec_key().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let sig = EcdsaSig::sign(data, &ec).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        sig.to_der().map_err(|_| ErrorCode::UNKNOWN_ERROR)
    }
}

fn sw_verify(
    pkey: &PKey<Private>,
    digest: Option<MessageDigest>,
    pad: Padding,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorCode> {
    let md = match digest {
        Some(m) => m,
        None => return sw_verify_no_digest(pkey, pad, data, signature),
    };
    let mut verifier = Verifier::new(md, pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
    if is_rsa(pkey) {
        verifier.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_PSS {
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            verifier.set_rsa_mgf1_md(md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
    }
    verifier.verify_oneshot(signature, data).map_err(|_| ErrorCode::UNKNOWN_ERROR)
}

fn sw_verify_no_digest(
    pkey: &PKey<Private>,
    pad: Padding,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorCode> {
    if is_rsa(pkey) {
        if pad == Padding::PKCS1_PSS {
            return Err(ErrorCode::UNSUPPORTED_DIGEST);
        }
        let rsa = pkey.rsa().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; rsa.size() as usize];
        match rsa.public_decrypt(signature, &mut out, pad) {
            Ok(n) => {
                out.truncate(n);
                Ok(out.as_slice() == data)
            }
            Err(_) => Ok(false),
        }
    } else {
        let ec = pkey.ec_key().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        match EcdsaSig::from_der(signature) {
            Ok(sig) => sig.verify(data, &ec).map_err(|_| ErrorCode::UNKNOWN_ERROR),
            Err(_) => Ok(false),
        }
    }
}

fn sw_rsa_crypt(
    pkey: &PKey<Private>,
    encrypt: bool,
    pad: Padding,
    oaep_digest: Option<MessageDigest>,
    mgf1_md: MessageDigest,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if encrypt {
        let mut enc = Encrypter::new(pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        enc.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_OAEP {
            enc.set_rsa_oaep_md(oaep_digest.unwrap_or_else(MessageDigest::sha1))
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            enc.set_rsa_mgf1_md(mgf1_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
        let len = enc.encrypt_len(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; len];
        let n = enc.encrypt(data, &mut out).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    } else {
        let mut dec = Decrypter::new(pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        dec.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_OAEP {
            dec.set_rsa_oaep_md(oaep_digest.unwrap_or_else(MessageDigest::sha1))
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            dec.set_rsa_mgf1_md(mgf1_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
        let len = dec.decrypt_len(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; len];
        let n = dec.decrypt(data, &mut out).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    }
}

fn check_authorized<T: Copy + PartialEq>(
    authorizations: &[KsKeyParam],
    expected: T,
    extract: impl Fn(&KsKeyParamValue) -> Option<T>,
    err: ErrorCode,
) -> Result<(), ErrorCode> {
    let mut has_any = false;
    for kp in authorizations {
        if let Some(val) = extract(kp.key_parameter_value()) {
            has_any = true;
            if val == expected {
                return Ok(());
            }
        }
    }
    if has_any {
        Err(err)
    } else {
        Ok(())
    }
}

fn enforce_authorizations(
    purpose: KeyPurpose,
    digest: Digest,
    padding: PaddingMode,
    mgf1_explicit: Option<Digest>,
    authorizations: &[KsKeyParam],
) -> Result<(), ErrorCode> {
    check_authorized(
        authorizations,
        purpose,
        |v| match v {
            KsKeyParamValue::KeyPurpose(p) => Some(*p),
            _ => None,
        },
        ErrorCode::INCOMPATIBLE_PURPOSE,
    )?;

    if matches!(purpose, KeyPurpose::SIGN | KeyPurpose::VERIFY) || padding == PaddingMode::RSA_OAEP
    {
        check_authorized(
            authorizations,
            digest,
            |v| match v {
                KsKeyParamValue::Digest(d) => Some(*d),
                _ => None,
            },
            ErrorCode::INCOMPATIBLE_DIGEST,
        )?;
    }

    check_authorized(
        authorizations,
        padding,
        |v| match v {
            KsKeyParamValue::PaddingMode(p) => Some(*p),
            _ => None,
        },
        ErrorCode::INCOMPATIBLE_PADDING_MODE,
    )?;

    if let (PaddingMode::RSA_OAEP, Some(mgf)) = (padding, mgf1_explicit) {
        if mgf == Digest::NONE {
            return Err(ErrorCode::UNSUPPORTED_MGF_DIGEST);
        }
        let authorized = authorizations.iter().any(|kp| {
            matches!(kp.key_parameter_value(), KsKeyParamValue::RsaOaepMgfDigest(d) if *d == mgf)
        });
        if !authorized {
            return Err(ErrorCode::INCOMPATIBLE_MGF_DIGEST);
        }
    }

    Ok(())
}

pub(crate) fn begin_software_operation(
    purpose: KeyPurpose,
    key_blob: &[u8],
    params: &[KeyParameter],
    authorizations: &[KsKeyParam],
) -> Result<BeginResult, ErrorCode> {
    let pkcs8 = decode_software_key_blob(key_blob).ok_or(ErrorCode::INVALID_KEY_BLOB)?;
    if !matches!(
        purpose,
        KeyPurpose::SIGN | KeyPurpose::VERIFY | KeyPurpose::ENCRYPT | KeyPurpose::DECRYPT
    ) {
        return Err(ErrorCode::UNSUPPORTED_PURPOSE);
    }

    let pkey = pkey_from_pkcs8(pkcs8)?;
    let rsa = is_rsa(&pkey);
    if !rsa && matches!(purpose, KeyPurpose::ENCRYPT | KeyPurpose::DECRYPT) {
        return Err(ErrorCode::UNSUPPORTED_PURPOSE);
    }

    let mut digest = Digest::NONE;
    let mut padding = PaddingMode::NONE;
    let mut mgf1_explicit: Option<Digest> = None;

    for kp in params {
        match (&kp.tag, &kp.value) {
            (&Tag::DIGEST, KeyParameterValue::Digest(d)) => digest = *d,
            (&Tag::PADDING, KeyParameterValue::PaddingMode(p)) => padding = *p,
            (&Tag::RSA_OAEP_MGF_DIGEST, KeyParameterValue::Digest(d)) => mgf1_explicit = Some(*d),
            _ => {}
        }
    }

    enforce_authorizations(purpose, digest, padding, mgf1_explicit, authorizations)?;

    let md = message_digest(digest)?;
    let pad = match purpose {
        KeyPurpose::SIGN | KeyPurpose::VERIFY => {
            if rsa {
                let pad = sign_padding(padding)?;
                if pad == Padding::PKCS1_PSS && md.is_none() {
                    return Err(ErrorCode::UNSUPPORTED_DIGEST);
                }
                pad
            } else {
                Padding::NONE
            }
        }
        KeyPurpose::ENCRYPT | KeyPurpose::DECRYPT => crypt_padding(padding)?,
        _ => return Err(ErrorCode::UNSUPPORTED_PURPOSE),
    };

    let mgf1_md = if pad == Padding::PKCS1_OAEP {
        match mgf1_explicit {
            Some(d) => message_digest(d)
                .map_err(|_| ErrorCode::UNSUPPORTED_MGF_DIGEST)?
                .ok_or(ErrorCode::UNSUPPORTED_MGF_DIGEST)?,
            None => MessageDigest::sha1(),
        }
    } else {
        MessageDigest::sha1()
    };

    let op = SwKeyMintOperation {
        state: Mutex::new(SwOpState {
            pkey: Some(pkey),
            purpose,
            digest: md,
            padding: pad,
            mgf1_digest: mgf1_md,
            buf: Vec::new(),
            finished: false,
        }),
    };
    let binder = BnKeyMintOperation::new_binder(op, BinderFeatures::default());
    // Per-operation auth tokens are matched by challenge, so it must be unpredictable.
    Ok(BeginResult { challenge: random(), params: Vec::new(), operation: Some(binder) })
}
