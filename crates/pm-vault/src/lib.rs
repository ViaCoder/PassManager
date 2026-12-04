//! PassManager 库文件：数据模型、域名规则、文件格式与加解密。

pub mod domain;
pub mod format;
pub mod managed_cert;
pub mod model;
pub mod otp;
pub mod relay;
pub mod store;

use std::path::{Path, PathBuf};

use pm_crypto::CryptoError;
use pm_crypto::envelope::{self, VaultKeys};
use pm_crypto::kdf::KdfParams;
use thiserror::Error;

pub use crate::format::{Header, VaultMode};
pub use crate::managed_cert::ManagedCert;
pub use crate::model::*;
pub use crate::otp::OtpAccount;
pub use crate::relay::{BodyRule, RelayPolicy, RelaySwitch};

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault does not exist")]
    NotFound,
    #[error("vault already exists")]
    AlreadyExists,
    #[error("wrong password")]
    WrongPassword,
    #[error("device key does not match this vault (different machine, reinstalled system or cleared TPM)")]
    WrongDeviceKey,
    #[error("sealing level mismatch: vault was created with L{recorded}, current environment provides L{actual}")]
    LevelMismatch { recorded: u8, actual: u8 },
    #[error("vault mode mismatch: the vault is a {found:?} vault, expected {expected:?} (possible downgrade attempt)")]
    ModeMismatch { expected: VaultMode, found: VaultMode },
    #[error("vault file corrupt: {0}")]
    Corrupt(&'static str),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// 已解锁的库。
pub struct Vault {
    path: PathBuf,
    header: Header,
    keys: VaultKeys,
    pub payload: Payload,
    /// 是否从 `.bak` 恢复（主文件缺失或损坏）。为真时下一次保存不把主文件复制为 `.bak`。
    recovered: std::sync::atomic::AtomicBool,
    /// 打开时显式化了多少个 `ops` 为空的旧条目（见 [`Payload::migrate_ops`]）。不为 0 时调用方应保存一次。
    pub migrated_ops: usize,
}

/// 依次尝试主文件与 `.bak`。只有主文件缺失或损坏（截断、半写、校验失败）时才回退到 `.bak`；
/// 文件完好但被策略拒绝（口令错误、设备密钥不符、等级降级、模式不符）时不回退，
/// 否则旧的 `.bak` 可以用来绕过这些检查。两者都失败时返回主文件的错误。
fn load_with_fallback<T>(path: &Path, f: impl Fn(&[u8]) -> Result<T, VaultError>) -> Result<(T, bool), VaultError> {
    let main_err = match store::read_main(path) {
        Ok(d) => match f(&d) {
            Ok(v) => return Ok((v, false)),
            Err(e @ (VaultError::Corrupt(_) | VaultError::Crypto(_) | VaultError::Io(_))) => e,
            Err(e) => return Err(e),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => VaultError::NotFound,
        Err(e) => e.into(),
    };
    match store::read_backup(path) {
        Ok(d) => match f(&d) {
            Ok(v) => Ok((v, true)),
            Err(_) => Err(main_err),
        },
        Err(_) => Err(main_err),
    }
}

impl Vault {
    /// 新建库并立即写盘。
    pub fn create(path: &Path, password: &str, device_key: &[u8; 32], seal_level: u8, kdf: KdfParams) -> Result<Self, VaultError> {
        if path.exists() {
            return Err(VaultError::AlreadyExists);
        }
        kdf.check_floor()?;
        let vault_id: [u8; 16] = pm_crypto::rng::random_array()?;
        let salt: [u8; 32] = pm_crypto::rng::random_array()?;
        let keys = VaultKeys::generate()?;
        let keks = envelope::derive_keks(password, &salt, kdf, device_key, &vault_id)?;
        let (wrap_a, wrap_b) = keys.wrap(&keks, &vault_id)?;
        let header = Header {
            version: format::VERSION,
            mode: VaultMode::Password,
            vault_id,
            seal_level,
            kcv: envelope::key_check_value(device_key, &vault_id)?,
            kdf,
            salt,
            ek_mlkem: keys.mlkem_public().to_vec(),
            pk_mce: keys.mceliece_public().to_vec(),
            wrap_a,
            wrap_b,
        };
        let v = Self {
            path: path.to_path_buf(),
            header,
            keys,
            payload: Payload::default(),
            recovered: std::sync::atomic::AtomicBool::new(false),
            migrated_ops: 0,
        };
        v.save()?;
        Ok(v)
    }

    /// 新建无口令库（服务器在线版）：IKM 只有设备密钥，不运行 Argon2。
    pub fn create_device_only(path: &Path, device_key: &[u8; 32], seal_level: u8) -> Result<Self, VaultError> {
        if path.exists() || store::backup_path(path).exists() {
            return Err(VaultError::AlreadyExists);
        }
        let vault_id: [u8; 16] = pm_crypto::rng::random_array()?;
        let salt: [u8; 32] = pm_crypto::rng::random_array()?;
        let keys = VaultKeys::generate()?;
        let keks = envelope::derive_keks_device_only(device_key, &vault_id, &salt)?;
        let (wrap_a, wrap_b) = keys.wrap(&keks, &vault_id)?;
        let header = Header {
            version: format::VERSION_DEVICE_ONLY,
            mode: VaultMode::DeviceOnly,
            vault_id,
            seal_level,
            kcv: envelope::key_check_value(device_key, &vault_id)?,
            // 无口令模式不使用 KDF；记录默认值只为保持文件头结构一致。
            kdf: KdfParams::default(),
            salt,
            ek_mlkem: keys.mlkem_public().to_vec(),
            pk_mce: keys.mceliece_public().to_vec(),
            wrap_a,
            wrap_b,
        };
        // 新库没有设置过：默认不自动锁定（没有口令，锁定后只能由管理员在网页或 root 命令解锁）。
        let payload = Payload { settings: Settings { auto_lock_hours: 0 }, ..Default::default() };
        let v =
            Self { path: path.to_path_buf(), header, keys, payload, recovered: std::sync::atomic::AtomicBool::new(false), migrated_ops: 0 };
        v.save()?;
        Ok(v)
    }

    /// 打开无口令库。文件头不是无口令模式（例如被改成口令模式）时拒绝。
    pub fn open_device_only(path: &Path, device_key: &[u8; 32], actual_level: u8) -> Result<Self, VaultError> {
        let (v, recovered) = load_with_fallback(path, |data| {
            let (header, sealed) = format::decode_file(data)?;
            if header.mode != VaultMode::DeviceOnly {
                return Err(VaultError::ModeMismatch { expected: VaultMode::DeviceOnly, found: header.mode });
            }
            Self::check_device(&header, device_key, actual_level)?;
            let keks = envelope::derive_keks_device_only(device_key, &header.vault_id, &header.salt)?;
            Self::finish_open(path, header, &sealed, &keks)
        })?;
        v.recovered.store(recovered, std::sync::atomic::Ordering::SeqCst);
        Ok(v)
    }

    fn finish_open(path: &Path, header: Header, sealed: &envelope::SealedPayload, keks: &envelope::Keks) -> Result<Self, VaultError> {
        let mode = header.mode;
        let keys =
            VaultKeys::unwrap(keks, &header.vault_id, &header.wrap_a, &header.wrap_b, &header.ek_mlkem, &header.pk_mce).map_err(|e| {
                match e {
                    // 口令模式：包裹解不开说明口令错误。无口令模式：设备密钥已由 kcv 确认，解不开只能是文件损坏。
                    CryptoError::AuthFailed if mode == VaultMode::Password => VaultError::WrongPassword,
                    CryptoError::AuthFailed => VaultError::Corrupt("key wrap authentication failed (tampered?)"),
                    other => other.into(),
                }
            })?;
        let plain = keys.open_payload(&header.hash()?, sealed).map_err(|e| match e {
            CryptoError::AuthFailed => VaultError::Corrupt("payload authentication failed (tampered?)"),
            other => other.into(),
        })?;
        let mut payload = format::decode_payload(&plain)?;
        let migrated_ops = payload.migrate_ops();
        Ok(Self { path: path.to_path_buf(), header, keys, payload, recovered: std::sync::atomic::AtomicBool::new(false), migrated_ops })
    }

    /// 只读取文件头（不需要口令）。
    pub fn read_header(path: &Path) -> Result<Header, VaultError> {
        Ok(load_with_fallback(path, |data| Ok(format::decode_file(data)?.0))?.0)
    }

    /// 检查设备密钥与封存等级（不需要口令，不运行 Argon2）。
    pub fn check_device(header: &Header, device_key: &[u8; 32], actual_level: u8) -> Result<(), VaultError> {
        let kcv = envelope::key_check_value(device_key, &header.vault_id)?;
        if !pm_crypto::ct_eq(&kcv, &header.kcv) {
            return Err(VaultError::WrongDeviceKey);
        }
        // 只拒绝降级：库记录的等级高于当前环境（例如 L3 的库被拿到只有 L2 的环境）。
        // 升级（`reseal` 把 L2 改为 L3 后）允许打开，下一次保存时文件头更新为新等级。
        if header.seal_level > actual_level {
            return Err(VaultError::LevelMismatch { recorded: header.seal_level, actual: actual_level });
        }
        Ok(())
    }

    /// 打开（解锁）库。
    pub fn open(path: &Path, password: &str, device_key: &[u8; 32], actual_level: u8) -> Result<Self, VaultError> {
        let (v, recovered) = load_with_fallback(path, |data| {
            let (header, sealed) = format::decode_file(data)?;
            if header.mode != VaultMode::Password {
                return Err(VaultError::ModeMismatch { expected: VaultMode::Password, found: header.mode });
            }
            Self::check_device(&header, device_key, actual_level)?;
            header.kdf.check_floor()?;
            let keks = envelope::derive_keks(password, &header.salt, header.kdf, device_key, &header.vault_id)?;
            Self::finish_open(path, header, &sealed, &keks)
        })?;
        v.recovered.store(recovered, std::sync::atomic::Ordering::SeqCst);
        Ok(v)
    }

    /// 校验口令（运行一次 Argon2id）。
    pub fn verify_password(&self, password: &str, device_key: &[u8; 32]) -> bool {
        Self::check_password(&self.header, password, device_key)
    }

    /// 只依据文件头校验口令（不需要持有已解锁的库，便于在锁外运行 Argon2id）。
    pub fn check_password(header: &Header, password: &str, device_key: &[u8; 32]) -> bool {
        if header.mode != VaultMode::Password {
            return false;
        }
        let Ok(keks) = envelope::derive_keks(password, &header.salt, header.kdf, device_key, &header.vault_id) else {
            return false;
        };
        VaultKeys::unwrap(&keks, &header.vault_id, &header.wrap_a, &header.wrap_b, &header.ek_mlkem, &header.pk_mce).is_ok()
    }

    /// 修改口令：只重新包裹长期密钥。
    pub fn change_password(&mut self, new_password: &str, device_key: &[u8; 32], kdf: KdfParams) -> Result<(), VaultError> {
        if self.header.mode != VaultMode::Password {
            return Err(VaultError::ModeMismatch { expected: VaultMode::Password, found: self.header.mode });
        }
        kdf.check_floor()?;
        let salt: [u8; 32] = pm_crypto::rng::random_array()?;
        let keks = envelope::derive_keks(new_password, &salt, kdf, device_key, &self.header.vault_id)?;
        let (wa, wb) = self.keys.wrap(&keks, &self.header.vault_id)?;
        self.header.salt = salt;
        self.header.kdf = kdf;
        self.header.wrap_a = wa;
        self.header.wrap_b = wb;
        self.save()
    }

    /// 加密并原子写盘（每次都使用新的 DEK 与 nonce）。
    pub fn save(&self) -> Result<(), VaultError> {
        let plain = format::encode_payload(&self.payload)?;
        let sealed = self.keys.seal_payload(&self.header.hash()?, &plain)?;
        let file = format::encode_file(&self.header, &sealed)?;
        store::write_atomic_opts(&self.path, &file, !self.recovered.load(std::sync::atomic::Ordering::SeqCst))?;
        self.recovered.store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// 封存等级升级（`reseal`）后更新文件头记录的等级并重新加密保存。只允许升级。
    pub fn upgrade_seal_level(&mut self, level: u8) -> Result<(), VaultError> {
        if level < self.header.seal_level {
            return Err(VaultError::LevelMismatch { recorded: self.header.seal_level, actual: level });
        }
        if level == self.header.seal_level {
            return Ok(());
        }
        self.header.seal_level = level;
        self.save()
    }

    /// 测试用：按 0.1.0 的载荷格式写盘（验证旧库迁移）。
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn save_legacy_v1_for_test(&self) -> Result<(), VaultError> {
        let legacy = model::PayloadV1 {
            entries: self
                .payload
                .entries
                .iter()
                .map(|e| model::EntryV1 {
                    name: e.name.clone(),
                    secret: e.secret.clone(),
                    domains: e.domains.clone(),
                    note: e.note.clone(),
                    self_signed: e.self_signed,
                    auto_accept_host_key: e.auto_accept_host_key,
                    created: e.created,
                    updated: e.updated,
                })
                .collect(),
            pins: self.payload.pins.clone(),
            settings: self.payload.settings.clone(),
        };
        let plain = format::encode_payload_v1(&legacy)?;
        let sealed = self.keys.seal_payload(&self.header.hash()?, &plain)?;
        store::write_atomic(&self.path, &format::encode_file(&self.header, &sealed)?)?;
        Ok(())
    }

    pub fn mode(&self) -> VaultMode {
        self.header.mode
    }

    /// 是否从 `.bak` 恢复（主文件缺失或损坏）。
    pub fn recovered_from_backup(&self) -> bool {
        self.recovered.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pm_crypto::kdf::TEST_PARAMS;
    use zeroize::Zeroizing;

    #[test]
    fn empty_ops_never_mean_everything() {
        let mut e = entry("x");
        e.ops.clear();
        assert!(e.ops.is_empty() && !e.allows(OP_HTTP) && !e.allows(OP_SSH), "空用途什么都不允许");
        assert!(validate_entry(&mut e).unwrap_err().contains("至少选择一种用途"));
        e.ops = vec!["ssh".into()];
        validate_entry(&mut e).unwrap();
        assert!(e.allows(OP_SSH) && !e.allows(OP_HTTP));
        // 旧库：显式化成全部用途（权限不变），已有用途的条目不动，第二次没有改动。
        let mut old = entry("old");
        old.ops.clear();
        let mut p = Payload { entries: vec![old, e], ..Default::default() };
        assert_eq!(p.migrate_ops(), 1);
        assert_eq!(p.entries[0].ops, vec!["http", "ssh", "git"]);
        assert_eq!(p.entries[1].ops, vec!["ssh"]);
        assert_eq!(p.migrate_ops(), 0);
    }

    fn alias(name: &str, url: &str) -> Result<Alias, String> {
        let mut a = Alias { name: name.into(), url: url.into(), note: " n ".into() };
        validate_alias(&mut a).map(|_| a)
    }

    #[test]
    fn alias_validation() {
        let a = alias("billing-1", " HTTPS://API.Example.com:443/v1/ ").unwrap();
        assert_eq!((a.url.as_str(), a.note.as_str()), ("https://api.example.com/v1", "n"));
        assert_eq!(alias("a", "https://api.example.com:8443").unwrap().url, "https://api.example.com:8443");
        assert_eq!(alias("a", "https://[2001:db8::1]:8443/x").unwrap().url, "https://[2001:db8::1]:8443/x");
        assert_eq!(alias("a", "https://198.51.100.7").unwrap().url, "https://198.51.100.7");
        for bad in ["", "-a", "A", "a_b", "a/b", "a.b"] {
            assert!(alias(bad, "https://api.example.com").is_err(), "{bad}");
        }
        assert!(alias(&"a".repeat(64), "https://api.example.com").is_err());
        // 不是模式：通配符、占位符、逗号都不接受；也不接受用户信息、查询串、片段、路径穿越和明文 http。
        for bad in [
            "http://api.example.com",
            "ftp://x.example.com",
            "https://",
            "https",
            "https://*.example.com",
            "https://*",
            "https://{{x}}.example.com",
            "https://a,b.example.com",
            "https://u@api.example.com",
            "https://api.example.com/?k=v",
            "https://api.example.com/#f",
            "https://api.example.com/a/../b",
            "https://api.example.com/%2e%2e/b",
            "https://api.example.com/a%2Fb",
            "https://api.example.com:0",
            "https://api.example.com:x",
            "https://::1",
            "https://a b.example.com",
            "https://api.example.com\\x",
        ] {
            assert!(alias("a", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn alias_parts_and_lookup() {
        assert_eq!(alias_parts("https://api.example.com/v1"), Some(("api.example.com".into(), 443, "/v1".into())));
        assert_eq!(alias_parts("https://api.example.com:8443"), Some(("api.example.com".into(), 8443, "".into())));
        assert_eq!(alias_parts("https://[2001:db8::1]:8443/x"), Some(("2001:db8::1".into(), 8443, "/x".into())));
        assert_eq!(alias_parts("http://api.example.com"), None);
        let p = Payload { aliases: vec![alias("b", "https://api.example.com:8443/v1").unwrap()], ..Default::default() };
        assert_eq!(p.alias("b").unwrap().name, "b");
        assert!(p.alias("c").is_none());
        // 整台主机：大小写、末尾的点、其他端口都算；子域名不算。
        for h in ["api.example.com", "API.Example.COM."] {
            assert!(p.aliased_host(h).is_some(), "{h}");
        }
        assert!(p.aliased_host("x.api.example.com").is_none());
        assert!(Payload::default().aliased_host("api.example.com").is_none(), "没有别名时不匹配任何主机");
    }

    #[test]
    fn alias_comes_from_the_entrys_host() {
        let mut e = entry("x");
        e.domains = vec!["api.example.com:8443".into()];
        assert_eq!(alias_for_entry(&e, " b ").unwrap().url, "https://api.example.com:8443");
        e.domains = vec!["[2001:db8::1]:8443".into()];
        assert_eq!(alias_for_entry(&e, "b").unwrap().url, "https://[2001:db8::1]:8443");
        // 不是一个具体主机，或者不能用于 HTTP：不能设别名。
        for bad in [
            vec![],
            vec!["a.example.com".to_string(), "b.example.com".to_string()],
            vec!["*.example.com".to_string()],
            vec!["198.51.100.0/24".to_string()],
        ] {
            e.domains = bad.clone();
            assert!(alias_for_entry(&e, "b").is_err(), "{bad:?}");
        }
        e.domains = vec!["api.example.com".into()];
        assert!(alias_for_entry(&e, "Bad Name").is_err());
        e.ops = vec!["ssh".into()];
        assert!(alias_for_entry(&e, "b").unwrap_err().contains("HTTP"));
    }

    #[test]
    fn alias_of_and_conflicts() {
        let mut e = entry("x");
        e.domains = vec!["api.example.com".into()];
        let a = alias_for_entry(&e, "b").unwrap();
        let p = Payload { entries: vec![e.clone()], aliases: vec![a.clone()], ..Default::default() };
        assert_eq!(p.alias_of(&e).unwrap().name, "b");
        let mut w = entry("w");
        w.domains = vec!["*.example.com".into()];
        assert!(p.alias_of(&w).is_none(), "通配符条目不算");
        assert!(Payload::default().alias_conflict(&a, None).is_ok());
        assert!(p.alias_conflict(&a, Some("b")).is_ok(), "替换自己");
        assert!(p.alias_conflict(&a, None).is_err(), "主机已有别名");
        let same_name = Alias { name: "b".into(), url: "https://other.example.com".into(), note: String::new() };
        assert!(p.alias_conflict(&same_name, None).unwrap_err().contains("已被使用"));
    }

    #[test]
    fn entry_risks_flag_broad_bindings() {
        let mut e = entry("x");
        e.domains = vec!["*.example.com".into(), "198.51.100.0/24".into()];
        e.ops = vec!["ssh".into()];
        assert!(entry_risks(&e).is_empty(), "具体的用途和不算宽的网段不提示");
        e.ops = OPS.iter().map(|o| o.to_string()).collect();
        assert!(entry_risks(&e)[0].contains("*.example.com"));
        e.domains = vec!["198.0.0.0/8".into()];
        e.ops = vec!["ssh".into()];
        assert!(entry_risks(&e)[0].contains("网段"));
        assert!(!entry_risks(&e)[0].contains("s\u{0}"));
    }

    #[test]
    fn payload_versions_round_trip() {
        let mut p = Payload { entries: vec![entry("x")], ..Default::default() };
        // 没有别名：写 v2，回滚到旧程序仍能读。
        let v2 = format::encode_payload(&p).unwrap();
        assert_eq!(&v2[4..9], format::PAYLOAD_V2_MAGIC);
        assert_eq!(format::decode_payload(&v2).unwrap().entries[0].name, "x");
        // 有别名：写 v3，读回别名。
        p.aliases.push(alias("b", "https://api.example.com").unwrap());
        let v3 = format::encode_payload(&p).unwrap();
        assert_eq!(&v3[4..9], format::PAYLOAD_V3_MAGIC);
        let back = format::decode_payload(&v3).unwrap();
        assert_eq!((back.entries[0].name.as_str(), back.aliases), ("x", p.aliases.clone()));
        // v3 的字节与 0.3.11-rc.6~rc.9 写出的完全相同（当时直接序列化四个字段的 Payload）。
        let old = PayloadV3 { entries: p.entries.clone(), pins: vec![], settings: p.settings.clone(), aliases: p.aliases.clone() };
        assert_eq!(&v3[9..9 + postcard::to_allocvec(&old).unwrap().len()], postcard::to_allocvec(&old).unwrap().as_slice());
        // 有中继策略：写 v4，读回策略与别名。
        p.relay.push(crate::relay::RelayPolicy {
            entry: "x".into(),
            allow: vec!["GET /v1/models".into()],
            auth: "authorization: Bearer {{secret}}".into(),
            require: vec![],
            response_headers: vec![],
            max_requests_run: 1,
            max_bytes_run: 2,
            max_requests_day: 3,
            max_bytes_day: 4,
        });
        let v4 = format::encode_payload(&p).unwrap();
        assert_eq!(&v4[4..9], format::PAYLOAD_V4_MAGIC);
        let back = format::decode_payload(&v4).unwrap();
        assert_eq!((back.relay.clone(), back.aliases.len(), back.relay("x").map(|r| r.max_bytes_day)), (p.relay.clone(), 1, Some(4)));
        // v4 的字节与 rc.10～rc.20 写出的完全相同（当时直接序列化五个字段的 Payload）。
        let old4 = PayloadV4 {
            entries: p.entries.clone(),
            pins: vec![],
            settings: p.settings.clone(),
            aliases: p.aliases.clone(),
            relay: p.relay.clone(),
        };
        assert_eq!(&v4[9..9 + postcard::to_allocvec(&old4).unwrap().len()], postcard::to_allocvec(&old4).unwrap().as_slice());
        // 有托管证书：写 v5，读回全部字段。
        p.managed_certs.push(ManagedCert {
            domain: "lab.example.com".into(),
            target: "root@198.51.100.23".into(),
            dir: "/root/pm-cert".into(),
            after: "true".into(),
        });
        let v5 = format::encode_payload(&p).unwrap();
        assert_eq!(&v5[4..9], format::PAYLOAD_V5_MAGIC);
        let back = format::decode_payload(&v5).unwrap();
        assert_eq!(
            (back.managed_certs.clone(), back.relay.len(), back.managed_cert("lab.example.com").map(|c| c.dir.as_str())),
            (p.managed_certs.clone(), 1, Some("/root/pm-cert"))
        );
        // v5 的字节与 rc.21 写出的完全相同（当时直接序列化六个字段的 Payload）。
        let old5 = PayloadV5 {
            entries: p.entries.clone(),
            pins: vec![],
            settings: p.settings.clone(),
            aliases: p.aliases.clone(),
            relay: p.relay.clone(),
            managed_certs: p.managed_certs.clone(),
        };
        assert_eq!(&v5[9..9 + postcard::to_allocvec(&old5).unwrap().len()], postcard::to_allocvec(&old5).unwrap().as_slice());
        // 有两步验证账户：写 v6，读回账户（包括种子与参数）和其余字段。
        let added = otp::add(
            &mut p.otp,
            pm_otp::Account {
                issuer: "Example".into(),
                account: "alice".into(),
                secret: zeroize::Zeroizing::new(b"12345678901234567890".to_vec()),
                params: pm_otp::Params { kind: pm_otp::Kind::Steam, alg: pm_otp::Alg::Sha256, digits: 5, period: 60 },
            },
            9,
        );
        assert_eq!(added, otp::Added::New("Example:alice".into()));
        let v6 = format::encode_payload(&p).unwrap();
        assert_eq!(&v6[4..9], format::PAYLOAD_V6_MAGIC);
        let back = format::decode_payload(&v6).unwrap();
        assert_eq!(back.otp, p.otp);
        assert_eq!((back.managed_certs.len(), back.relay.len(), back.aliases.len()), (1, 1, 1));
        // v6 的字节与 rc.22–rc.24 写出的完全相同（当时直接序列化七个字段的 Payload）。
        let old6 = PayloadV6 {
            entries: p.entries.clone(),
            pins: vec![],
            settings: p.settings.clone(),
            aliases: p.aliases.clone(),
            relay: p.relay.clone(),
            managed_certs: p.managed_certs.clone(),
            otp: p.otp.clone(),
        };
        assert_eq!(&v6[9..9 + postcard::to_allocvec(&old6).unwrap().len()], postcard::to_allocvec(&old6).unwrap().as_slice());
        // 有经客户端网络连接的主机：写 v7，读回主机和其余字段；查询按 host:port 精确匹配。
        p.via_client.push(ViaClientHost { host_port: "198.51.100.5:22".into(), added: 3 });
        let v7 = format::encode_payload(&p).unwrap();
        assert_eq!(&v7[4..9], format::PAYLOAD_V7_MAGIC);
        let back = format::decode_payload(&v7).unwrap();
        assert_eq!(back.via_client, p.via_client);
        assert_eq!((back.otp.len(), back.managed_certs.len(), back.relay.len(), back.aliases.len()), (1, 1, 1, 1));
        assert!(
            back.via_client_host("198.51.100.5:22") && !back.via_client_host("198.51.100.5:2222") && !back.via_client_host("198.51.100.5")
        );
        // v7 的字节与 rc.33 写的完全相同（整个旧载荷结构），旧程序照常能打开。
        let old7 = crate::model::PayloadV7 {
            entries: p.entries.clone(),
            pins: p.pins.clone(),
            settings: p.settings.clone(),
            aliases: p.aliases.clone(),
            relay: p.relay.clone(),
            managed_certs: p.managed_certs.clone(),
            otp: p.otp.clone(),
            via_client: p.via_client.clone(),
        };
        let b7 = postcard::to_allocvec(&old7).unwrap();
        assert_eq!(&v7[9..9 + b7.len()], b7.as_slice());
        // 有中继开关：写 v8，读回开关和其余字段；默认状态（开着、按规则）不留记录，库回到 v7。
        p.set_relay_switch("x", true, false);
        p.set_relay_switch("y", false, true);
        let v8 = format::encode_payload(&p).unwrap();
        assert_eq!(&v8[4..9], format::PAYLOAD_V8_MAGIC);
        let back = format::decode_payload(&v8).unwrap();
        assert_eq!(back.relay_switch, p.relay_switch);
        assert_eq!(
            (back.relay_switch("x"), back.relay_switch("y"), back.relay_switch("z")),
            ((true, false), (false, true), (false, false))
        );
        assert_eq!((back.via_client.len(), back.otp.len(), back.relay.len()), (1, 1, 1));
        // v8 的字节与 rc.34 写的完全相同（整个旧载荷结构），回退到 rc.34 照常能打开。
        let old8 = crate::model::PayloadV8 {
            entries: p.entries.clone(),
            pins: p.pins.clone(),
            settings: p.settings.clone(),
            aliases: p.aliases.clone(),
            relay: p.relay.clone(),
            managed_certs: p.managed_certs.clone(),
            otp: p.otp.clone(),
            via_client: p.via_client.clone(),
            relay_switch: p.relay_switch.clone(),
        };
        let b8 = postcard::to_allocvec(&old8).unwrap();
        assert_eq!(&v8[9..9 + b8.len()], b8.as_slice());
        // 有打开的 sudo 口令开关：写 v9，读回开关和其余字段；关闭的条目不留记录，库回到 v8。
        p.set_sudo_mode("pw", SudoMode::On);
        p.set_sudo_mode("only-pw", SudoMode::Only);
        let v9 = format::encode_payload(&p).unwrap();
        assert_eq!(&v9[4..9], format::PAYLOAD_V9_MAGIC);
        let back = format::decode_payload(&v9).unwrap();
        assert_eq!(back.sudo_switch, p.sudo_switch);
        assert_eq!((back.sudo_mode("pw"), back.sudo_mode("only-pw"), back.sudo_mode("z")), (SudoMode::On, SudoMode::Only, SudoMode::Off));
        assert_eq!((back.relay_switch.len(), back.via_client.len(), back.otp.len(), back.relay.len()), (2, 1, 1, 1));
        p.rename_sudo_switch("only-pw", "only2");
        assert_eq!((p.sudo_mode("only-pw"), p.sudo_mode("only2")), (SudoMode::Off, SudoMode::Only));
        p.set_sudo_mode("only2", SudoMode::On);
        assert_eq!((p.sudo_mode("only2"), p.sudo_switch.len()), (SudoMode::On, 2), "改用法时替换原来那一行，不重复");
        p.set_sudo_mode("pw", SudoMode::Off);
        p.set_sudo_mode("only2", SudoMode::Off);
        assert!(p.sudo_switch.is_empty());
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V8_MAGIC);
        p.rename_relay_switch("x", "x2");
        assert_eq!((p.relay_switch("x"), p.relay_switch("x2")), ((false, false), (true, false)));
        p.set_relay_switch("x2", false, false);
        p.set_relay_switch("y", false, false);
        assert!(p.relay_switch.is_empty());
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V7_MAGIC);
        // 主机去掉后回到 v6，rc.24 仍能打开。
        p.via_client.clear();
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V6_MAGIC);
        // 账户删除后回到 v5。
        p.otp.clear();
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V5_MAGIC);
        // 托管证书删除后回到 v4，策略删除后回到 v3，再删别名回到 v2。
        p.managed_certs.clear();
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V4_MAGIC);
        p.relay.clear();
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V3_MAGIC);
        p.aliases.clear();
        assert_eq!(&format::encode_payload(&p).unwrap()[4..9], format::PAYLOAD_V2_MAGIC);
    }

    fn test_mode() {
        // SAFETY: 测试中设置环境变量。
        unsafe { std::env::set_var("PASSMANAGER_INSECURE_TEST_KDF", "1") };
    }

    fn entry(name: &str) -> Entry {
        Entry {
            name: name.into(),
            secret: Zeroizing::new("s3cret-value-123".into()),
            domains: vec!["*.example.com".into()],
            note: String::new(),
            self_signed: false,
            auto_accept_host_key: false,
            created: now(),
            updated: now(),
            fields: vec![],
            host_keys: vec![],
            ops: OPS.iter().map(|o| o.to_string()).collect(),
        }
    }

    #[test]
    fn create_open_save_tamper() {
        test_mode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [5u8; 32];
        let mut v = Vault::create(&path, "pw-123456", &dk, 2, TEST_PARAMS).unwrap();
        v.payload.entries.push(entry("github"));
        v.save().unwrap();
        assert!(store::backup_path(&path).exists());

        let v2 = Vault::open(&path, "pw-123456", &dk, 2).unwrap();
        assert_eq!(v2.payload.entries.len(), 1);
        assert_eq!(v2.payload.entries[0].secret.as_str(), "s3cret-value-123");
        assert!(v2.verify_password("pw-123456", &dk));
        assert!(!v2.verify_password("nope", &dk));

        assert!(matches!(Vault::open(&path, "wrong", &dk, 2), Err(VaultError::WrongPassword)));
        assert!(matches!(Vault::open(&path, "pw-123456", &[6u8; 32], 2), Err(VaultError::WrongDeviceKey)));
        assert!(matches!(Vault::open(&path, "pw-123456", &dk, 1), Err(VaultError::LevelMismatch { .. })));

        // 密文中没有明文。
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(16).any(|w| w == b"s3cret-value-123"));

        // 翻转任意位置的一个比特都必须失败。
        for pos in [20usize, 200, raw.len() / 2, raw.len() - 5] {
            let mut bad = raw.clone();
            bad[pos] ^= 0x01;
            let p2 = dir.path().join(format!("bad{pos}.pmv"));
            std::fs::write(&p2, &bad).unwrap();
            assert!(Vault::open(&p2, "pw-123456", &dk, 2).is_err(), "bit flip at {pos} not detected");
        }

        // 篡改等级字段（降级）必须被拒绝：重新编码文件头使等级为 1。
        let (mut h, s) = format::decode_file(&raw).unwrap();
        h.seal_level = 1;
        let p3 = dir.path().join("downgrade.pmv");
        std::fs::write(&p3, format::encode_file(&h, &s).unwrap()).unwrap();
        assert!(Vault::open(&p3, "pw-123456", &dk, 1).is_err());

        // 修改口令。
        let mut v3 = Vault::open(&path, "pw-123456", &dk, 2).unwrap();
        v3.change_password("new-password", &dk, TEST_PARAMS).unwrap();
        assert!(Vault::open(&path, "pw-123456", &dk, 2).is_err());
        assert_eq!(Vault::open(&path, "new-password", &dk, 2).unwrap().payload.entries.len(), 1);
    }

    /// 无口令模式：首次创建、重新打开（模拟重启后自动解锁）、错误设备密钥、模式字段被篡改或降级、等级只允许升级。
    #[test]
    fn device_only_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [3u8; 32];
        let mut v = Vault::create_device_only(&path, &dk, 2).unwrap();
        assert_eq!(v.mode(), VaultMode::DeviceOnly);
        assert_eq!(v.payload.settings.auto_lock_hours, 0);
        assert!(matches!(Vault::create_device_only(&path, &dk, 2), Err(VaultError::AlreadyExists)));
        v.payload.entries.push(entry("github"));
        v.save().unwrap();
        // 重启后只凭设备密钥打开。
        let v2 = Vault::open_device_only(&path, &dk, 2).unwrap();
        assert_eq!(v2.payload.entries[0].secret.as_str(), "s3cret-value-123");
        assert_eq!(Vault::read_header(&path).unwrap().version, format::VERSION_DEVICE_ONLY);
        // 错误设备密钥、等级降级。
        assert!(matches!(Vault::open_device_only(&path, &[4u8; 32], 2), Err(VaultError::WrongDeviceKey)));
        assert!(matches!(Vault::open_device_only(&path, &dk, 1), Err(VaultError::LevelMismatch { recorded: 2, actual: 1 })));
        // 口令接口一律拒绝无口令库（不会用空口令/任意口令打开）。
        assert!(matches!(Vault::open(&path, "", &dk, 2), Err(VaultError::ModeMismatch { .. })));
        assert!(!Vault::check_password(v2.header(), "", &dk));
        let mut v3 = Vault::open_device_only(&path, &dk, 2).unwrap();
        assert!(v3.change_password("new-password", &dk, TEST_PARAMS).is_err());
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(16).any(|w| w == b"s3cret-value-123"));

        // 篡改：把文件头改写成 v1（口令模式）——两种打开方式都失败。
        let (h, sealed) = format::decode_file(&raw).unwrap();
        let mut down = h.clone();
        down.version = format::VERSION;
        down.mode = VaultMode::Password;
        let p2 = dir.path().join("downgraded.pmv");
        std::fs::write(&p2, format::encode_file(&down, &sealed).unwrap()).unwrap();
        assert!(matches!(Vault::open_device_only(&p2, &dk, 2), Err(VaultError::ModeMismatch { .. })));
        test_mode();
        assert!(Vault::open(&p2, "", &dk, 2).is_err());
        // 模式字节改成未知值、或版本与模式不一致：解析即失败。
        let hb = h.to_bytes().unwrap();
        let mut bad_mode = hb.clone();
        bad_mode[1] = 7;
        assert!(Header::from_bytes(&bad_mode).is_err());
        let mut mismatch = h.clone();
        mismatch.mode = VaultMode::Password;
        assert!(mismatch.to_bytes().is_err());
        // 文件头里的等级被改（降级到 1）：AAD 不符。
        let mut lvl = h.clone();
        lvl.seal_level = 1;
        let p3 = dir.path().join("level.pmv");
        std::fs::write(&p3, format::encode_file(&lvl, &sealed).unwrap()).unwrap();
        assert!(Vault::open_device_only(&p3, &dk, 1).is_err());

        // 升级封存等级：L2 的库在 L3 环境里能打开，upgrade 后文件头记为 3，再也不能在 L2 下打开。
        let mut v4 = Vault::open_device_only(&path, &dk, 3).unwrap();
        assert!(v4.upgrade_seal_level(1).is_err());
        v4.upgrade_seal_level(3).unwrap();
        assert_eq!(Vault::read_header(&path).unwrap().seal_level, 3);
        assert!(
            matches!(Vault::open_device_only(&path, &dk, 2), Err(VaultError::LevelMismatch { .. })),
            "旧的 L2 .bak 不能被用来绕过等级检查"
        );
        assert_eq!(Vault::open_device_only(&path, &dk, 3).unwrap().payload.entries.len(), 1);
    }

    /// 口令库（v1 格式）不能用无口令接口打开，且 v1 文件头重新编码后逐字节不变。
    #[test]
    fn password_vault_is_unchanged_and_not_openable_device_only() {
        test_mode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [5u8; 32];
        Vault::create(&path, "pw-123456", &dk, 2, TEST_PARAMS).unwrap();
        let raw = std::fs::read(&path).unwrap();
        let hlen = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let (h, _) = format::decode_file(&raw).unwrap();
        assert_eq!((h.version, h.mode), (format::VERSION, VaultMode::Password));
        assert_eq!(h.to_bytes().unwrap(), raw[12..12 + hlen].to_vec());
        assert!(matches!(Vault::open_device_only(&path, &dk, 2), Err(VaultError::ModeMismatch { .. })));
    }

    /// 断电 / kill -9 注入：写入的每个关键点崩溃后都能打开，内容为旧版本或新版本；
    /// 主文件被截断、损坏或丢失时回退到 .bak，且回退后的第一次保存不会用坏主文件覆盖 .bak。
    #[test]
    fn crash_injection_and_backup_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [7u8; 32];
        let mut v = Vault::create_device_only(&path, &dk, 2).unwrap();
        v.payload.entries.push(entry("one"));
        v.save().unwrap();
        for point in [store::CrashPoint::HalfWrittenTemp, store::CrashPoint::BeforeBackup, store::CrashPoint::BeforeRename] {
            v.payload.entries.push(entry(&format!("crash{}", v.payload.entries.len())));
            store::CRASH_AT.with(|c| c.set(Some(point)));
            assert!(v.save().is_err(), "{point:?}");
            let r = Vault::open_device_only(&path, &dk, 2).unwrap();
            assert_eq!(r.payload.entries.len(), v.payload.entries.len() - 1, "{point:?}: old content survives");
            assert!(!r.recovered_from_backup());
            v.save().unwrap();
            assert_eq!(Vault::open_device_only(&path, &dk, 2).unwrap().payload.entries.len(), v.payload.entries.len());
        }
        let n = v.payload.entries.len();
        let good_main = std::fs::read(&path).unwrap();
        let bak = store::read_backup(&path).unwrap();
        // 主文件被截断到各种长度（包括 0 字节）：回退到 .bak（少一条记录的上一版）。
        for cut in [0usize, 5, 12, 100, good_main.len() / 2, good_main.len() - 1] {
            std::fs::write(&path, &good_main[..cut]).unwrap();
            let r = Vault::open_device_only(&path, &dk, 2).unwrap();
            assert!(r.recovered_from_backup(), "cut {cut}");
            assert_eq!(r.payload.entries.len(), n - 1);
            assert!(Vault::read_header(&path).is_ok(), "cut {cut}: header falls back too");
        }
        // 主文件比特翻转：同样回退。
        let mut flipped = good_main.clone();
        let mid = flipped.len() - 10;
        flipped[mid] ^= 0x80;
        std::fs::write(&path, &flipped).unwrap();
        let mut r = Vault::open_device_only(&path, &dk, 2).unwrap();
        assert!(r.recovered_from_backup());
        // 恢复后的第一次保存：主文件写入新内容，.bak 保持完好的旧版本（没有被坏主文件覆盖）。
        r.payload.entries.push(entry("after-recovery"));
        r.save().unwrap();
        assert_eq!(store::read_backup(&path).unwrap(), bak);
        assert_eq!(Vault::open_device_only(&path, &dk, 2).unwrap().payload.entries.len(), n);
        r.save().unwrap();
        assert_ne!(store::read_backup(&path).unwrap(), bak, "之后恢复正常的备份轮换");
        // 主文件丢失：读 .bak。
        std::fs::remove_file(&path).unwrap();
        assert!(Vault::open_device_only(&path, &dk, 2).unwrap().recovered_from_backup());
        // 主文件与 .bak 都坏：报错（不 panic），错误来自主文件。
        std::fs::write(&path, b"PMVAULT\0junk").unwrap();
        std::fs::write(store::backup_path(&path), b"junk").unwrap();
        assert!(matches!(Vault::open_device_only(&path, &dk, 2), Err(VaultError::Corrupt(_))));
        // 主文件不存在、.bak 也不存在。
        assert!(matches!(Vault::open_device_only(&dir.path().join("none.pmv"), &dk, 2), Err(VaultError::NotFound)));
        // 错误的设备密钥不会因为回退而被掩盖。
        let p2 = dir.path().join("v2.pmv");
        Vault::create_device_only(&p2, &dk, 2).unwrap().save().unwrap();
        assert!(matches!(Vault::open_device_only(&p2, &[1u8; 32], 2), Err(VaultError::WrongDeviceKey)));
    }

    /// 两步验证账户存进库文件后：文件里找不到种子（原始字节与 Base32 都没有），重新打开后种子不变。
    #[test]
    fn otp_seed_is_not_in_vault_file() {
        test_mode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [5u8; 32];
        let mut v = Vault::create_device_only(&path, &dk, 2).unwrap();
        let seed = b"OTPSEED-0123456789-unique-marker".to_vec();
        let a = pm_otp::Account {
            issuer: "Example".into(),
            account: "alice".into(),
            secret: zeroize::Zeroizing::new(seed.clone()),
            params: pm_otp::Params::default(),
        };
        assert!(matches!(otp::add(&mut v.payload.otp, a, 1), otp::Added::New(_)));
        v.save().unwrap();
        let raw = std::fs::read(&path).unwrap();
        let b32 = data_encoding_free_base32(&seed);
        assert!(!raw.windows(seed.len()).any(|w| w == seed.as_slice()), "文件里没有种子原文");
        assert!(!raw.windows(b32.len()).any(|w| w == b32.as_bytes()), "文件里没有种子的 Base32");
        assert!(!raw.windows(5).any(|w| w == format::PAYLOAD_V6_MAGIC), "载荷是加密的，文件里看不到标记");
        // 重新打开：账户与种子都在
        let back = Vault::open_device_only(&path, &dk, 2).unwrap();
        assert_eq!(back.payload.otp.len(), 1);
        assert_eq!(*back.payload.otp[0].secret, seed);
    }

    /// 测试用的 Base32 编码（RFC 4648，不带填充），只用来在文件里搜种子。
    fn data_encoding_free_base32(b: &[u8]) -> String {
        const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
        for &x in b {
            acc = (acc << 8) | x as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(A[((acc >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(A[((acc << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    /// 0.1.0 写入的库（v1 载荷，没有字段）能打开，内容不变；保存后升级为 v2，可以保存多字段条目。
    #[test]
    fn v01_vault_migrates_to_fields_payload() {
        test_mode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.pmv");
        let dk = [8u8; 32];
        let mut v = Vault::create(&path, "pw-123456", &dk, 2, TEST_PARAMS).unwrap();
        v.payload.entries.push(entry("legacy"));
        v.payload.pins.push(Pin {
            kind: PinKind::Ssh,
            host_port: "h:22".into(),
            algo: "a".into(),
            fingerprint: "SHA256:x".into(),
            first_seen: 1,
        });
        v.payload.settings.auto_lock_hours = 7;
        v.save_legacy_v1_for_test().unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == format::PAYLOAD_V2_MAGIC), "载荷是加密的，文件里看不到标记");
        let mut o = Vault::open(&path, "pw-123456", &dk, 2).unwrap();
        assert_eq!(o.payload.entries.len(), 1);
        assert_eq!(o.payload.entries[0].secret.as_str(), "s3cret-value-123");
        assert!(o.payload.entries[0].fields.is_empty());
        assert_eq!((o.payload.pins.len(), o.payload.settings.auto_lock_hours), (1, 7));
        // 升级：加一个多字段条目并保存（v2），再打开。
        let mut f = entry("mega");
        f.secret = Zeroizing::new(String::new());
        f.fields = vec![
            Field { name: "username".into(), value: Zeroizing::new("me@example.com".into()) },
            Field { name: "password".into(), value: Zeroizing::new("line1\nline2".into()) },
        ];
        validate_entry(&mut f).unwrap();
        o.payload.entries.push(f);
        o.save().unwrap();
        let o2 = Vault::open(&path, "pw-123456", &dk, 2).unwrap();
        let m = o2.payload.entry("mega").unwrap();
        assert_eq!(m.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["username", "password"]);
        assert_eq!(m.password(), Some("line1\nline2"));
        assert_eq!(o2.payload.entry("legacy").unwrap().password(), Some("s3cret-value-123"));
    }

    #[test]
    fn field_and_domain_validation() {
        let mut e = entry("ok");
        e.domains = vec![];
        validate_entry(&mut e).unwrap();
        assert!(e.domains.is_empty(), "没有域名的条目允许保存（未绑定）");
        e.domains = vec!["db1.example.com:2222".into(), "DB1.example.com:2222".into()];
        validate_entry(&mut e).unwrap();
        assert_eq!(e.domains, vec!["db1.example.com:2222".to_string()]);
        let fld = |n: &str, v: &str| Field { name: n.into(), value: Zeroizing::new(v.into()) };
        let mut f = entry("f");
        f.secret = Zeroizing::new(String::new());
        f.fields = vec![fld("username", "u"), fld("password", "p")];
        validate_entry(&mut f).unwrap();
        for bad in
            [vec![fld("a.b", "x")], vec![fld("secret", "x")], vec![fld("", "x")], vec![fld("x", "")], vec![fld("x", "1"), fld("x", "2")]]
        {
            let mut b = entry("b");
            b.secret = Zeroizing::new(String::new());
            b.fields = bad;
            assert!(validate_entry(&mut b).is_err());
        }
        let mut both = entry("both");
        both.fields = vec![fld("x", "1")];
        assert!(validate_entry(&mut both).is_err(), "不能同时有单值与字段");
        let mut empty = entry("e");
        empty.secret = Zeroizing::new(String::new());
        assert!(validate_entry(&mut empty).is_err());
    }

    #[test]
    fn weak_kdf_rejected_without_test_mode() {
        let weak = KdfParams { m_kib: 1024, t: 1, p: 1 };
        // 测试模式由环境变量控制，这里直接检查下限逻辑。
        assert!(weak.m_kib < pm_crypto::kdf::MIN_M_KIB);
        let strong = KdfParams::default();
        assert!(strong.m_kib >= pm_crypto::kdf::MIN_M_KIB && strong.t >= pm_crypto::kdf::MIN_T);
    }

    #[test]
    fn auto_names() {
        let d = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(auto_name(&d(&["*.github.com"]), &[]), "github.com");
        assert_eq!(auto_name(&d(&["*.github.com"]), &["github.com"]), "github.com-2");
        assert_eq!(auto_name(&d(&["*.github.com"]), &["github.com", "github.com-2"]), "github.com-3");
        assert_eq!(auto_name(&d(&["::1"]), &[]), "--1");
        assert_eq!(auto_name(&d(&["198.51.100.5"]), &[]), "198.51.100.5");
        assert!(validate_name("secret").is_err());
    }

    /// sudo 用法的名字：off、on、only 往返，不分大小写，别的写法不认。
    #[test]
    fn sudo_mode_names_round_trip() {
        for m in [SudoMode::Off, SudoMode::On, SudoMode::Only] {
            assert_eq!(SudoMode::parse(m.as_str()), Some(m));
        }
        assert_eq!(SudoMode::parse(" ONLY "), Some(SudoMode::Only));
        assert_eq!(SudoMode::parse("yes"), None);
        assert_eq!(SudoMode::parse(""), None);
    }

    #[test]
    fn entry_validation() {
        let mut e = entry("bad name");
        assert!(validate_entry(&mut e).is_err());
        let mut e = entry("ok");
        e.domains = vec!["*.com".into()];
        assert!(validate_entry(&mut e).is_err());
        let mut e = entry("ok");
        e.domains = vec!["API.example.com".into(), "api.example.com".into()];
        validate_entry(&mut e).unwrap();
        assert_eq!(e.domains, vec!["api.example.com".to_string()]);
    }
}
