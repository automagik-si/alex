#![allow(dead_code)]

use alex_expert::adapter::{AdapterSpec, QWEN4_MOE_NVFP4_MINI_V1};
use alex_expert::admit::admit_base;
use alex_expert::anchor::{ChannelAnchor, load_public_key_file, write_keypair_files};
use alex_expert::oci::{OciIndex, OciManifest, format_sha256_digest, sha256_bytes};
use alex_expert::splice::{PackOptions, PackReport, pack_release};
use alex_expert::st_header::{TensorWriteSpec, write_safetensors_file};
use alex_vault::crypto::{hex_lower, random_bytes_32};
use alex_vault::store::write_private_atomic;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static SHARED_KEYS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

fn shared_keypair_bytes() -> &'static (Vec<u8>, Vec<u8>) {
    SHARED_KEYS.get_or_init(|| {
        let nonce = hex_lower(&random_bytes_32()[..6]);
        let dir = std::env::temp_dir().join(format!("alex-expert-shared-keys-{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        let pub_p = dir.join("pub.json");
        let sec_p = dir.join("sec.key");
        write_keypair_files(&pub_p, &sec_p).unwrap();
        let pub_b = fs::read(&pub_p).unwrap();
        let sec_b = fs::read(&sec_p).unwrap();
        let _ = fs::remove_dir_all(&dir);
        (pub_b, sec_b)
    })
}

pub const TEST_ADAPTER: &str = "qwen4_moe.nvfp4.mini.v1";
pub const TEST_CHANNEL: &str = "alex-code/stable";

pub struct TestEnv {
    pub root: PathBuf,
    pub base_dir: PathBuf,
    pub store_dir: PathBuf,
    pub anchor_dir: PathBuf,
    pub anchor_path: PathBuf,
    pub pub_path: PathBuf,
    pub sec_path: PathBuf,
    pub base_root: [u8; 32],
    pub base_root_hex: String,
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        // Restore writable perms before removing read-only test files.
        make_tree_writable(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn make_tree_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return;
            }
            if meta.is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        make_tree_writable(&entry.path());
                    }
                }
            } else {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn make_deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let v = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((v >> 56) as u8);
    }
    out
}

pub fn write_mini_slot_file(
    path: &Path,
    layer: u32,
    expert: u32,
    seed: u64,
    use_short_names: bool,
) {
    let spec: &AdapterSpec = &QWEN4_MOE_NVFP4_MINI_V1;
    let expected = spec.slot_tensors(layer, expert).unwrap();
    let payloads: Vec<(String, &'static str, &'static [u64], Vec<u8>)> = expected
        .into_iter()
        .enumerate()
        .map(|(i, t)| {
            let name = if use_short_names {
                t.suffix.to_string()
            } else {
                t.full_name
            };
            let data =
                make_deterministic_bytes(seed.wrapping_add(i as u64 * 131), t.byte_len as usize);
            (name, t.dtype, t.shape, data)
        })
        .collect();
    let specs: Vec<TensorWriteSpec<'_>> = payloads
        .iter()
        .map(|(name, dtype, shape, data)| TensorWriteSpec {
            name: name.as_str(),
            dtype,
            shape,
            data: data.as_slice(),
        })
        .collect();
    write_safetensors_file(path, &specs).unwrap();
}

/// Build a realistic 3-shard synthetic mini-NVFP4 checkpoint:
/// - Shard 1: trunk tensor + slot (0,0) + FIRST 6 tensors of slot (5,0)
/// - Shard 2: REMAINING 6 tensors of slot (5,0) (split slot!) + slot (5,1) + trunk norm
/// - Shard 3: untouched shard with slot (7,7) + lm_head
pub fn create_synthetic_mini_base(base_dir: &Path, base_seed: u64) {
    fs::create_dir_all(base_dir).unwrap();
    let spec = &QWEN4_MOE_NVFP4_MINI_V1;

    let shard1 = "model-00001-of-00003.safetensors";
    let shard2 = "model-00002-of-00003.safetensors";
    let shard3 = "model-00003-of-00003.safetensors";

    let mut weight_map: BTreeMap<String, String> = BTreeMap::new();
    let mut s1_items: Vec<(String, String, Vec<u64>, Vec<u8>)> = Vec::new();
    let mut s2_items: Vec<(String, String, Vec<u64>, Vec<u8>)> = Vec::new();
    let mut s3_items: Vec<(String, String, Vec<u64>, Vec<u8>)> = Vec::new();

    // Trunk tensor in shard 1
    let embed_name = "model.language_model.embed_tokens.weight".to_string();
    weight_map.insert(embed_name.clone(), shard1.into());
    s1_items.push((
        embed_name,
        "U8".into(),
        vec![16, 16],
        make_deterministic_bytes(base_seed + 1, 256),
    ));

    // Slot (0, 0) wholly in shard 1
    for (i, t) in spec.slot_tensors(0, 0).unwrap().into_iter().enumerate() {
        weight_map.insert(t.full_name.clone(), shard1.into());
        s1_items.push((
            t.full_name,
            t.dtype.into(),
            t.shape.to_vec(),
            make_deterministic_bytes(base_seed + 100 + i as u64, t.byte_len as usize),
        ));
    }

    // Slot (5, 0) SPLIT across shard 1 (first 6 F32 scale tensors) and shard 2 (last 6 tensors)!
    for (i, t) in spec.slot_tensors(5, 0).unwrap().into_iter().enumerate() {
        let data = make_deterministic_bytes(base_seed + 200 + i as u64, t.byte_len as usize);
        if i < 6 {
            weight_map.insert(t.full_name.clone(), shard1.into());
            s1_items.push((t.full_name, t.dtype.into(), t.shape.to_vec(), data));
        } else {
            weight_map.insert(t.full_name.clone(), shard2.into());
            s2_items.push((t.full_name, t.dtype.into(), t.shape.to_vec(), data));
        }
    }

    // Slot (5, 1) wholly in shard 2
    for (i, t) in spec.slot_tensors(5, 1).unwrap().into_iter().enumerate() {
        weight_map.insert(t.full_name.clone(), shard2.into());
        s2_items.push((
            t.full_name,
            t.dtype.into(),
            t.shape.to_vec(),
            make_deterministic_bytes(base_seed + 300 + i as u64, t.byte_len as usize),
        ));
    }

    // Trunk norm in shard 2
    let norm_name = "model.language_model.layers.5.input_layernorm.weight".to_string();
    weight_map.insert(norm_name.clone(), shard2.into());
    s2_items.push((
        norm_name,
        "F32".into(),
        vec![8],
        make_deterministic_bytes(base_seed + 400, 32),
    ));

    // Untouched shard 3: slot (7, 7) + lm_head
    for (i, t) in spec.slot_tensors(7, 7).unwrap().into_iter().enumerate() {
        weight_map.insert(t.full_name.clone(), shard3.into());
        s3_items.push((
            t.full_name,
            t.dtype.into(),
            t.shape.to_vec(),
            make_deterministic_bytes(base_seed + 500 + i as u64, t.byte_len as usize),
        ));
    }
    let head_name = "lm_head.weight".to_string();
    weight_map.insert(head_name.clone(), shard3.into());
    s3_items.push((
        head_name,
        "F32".into(),
        vec![4, 4],
        make_deterministic_bytes(base_seed + 600, 64),
    ));

    for (shard_name, items) in [
        (shard1, &s1_items),
        (shard2, &s2_items),
        (shard3, &s3_items),
    ] {
        let specs: Vec<TensorWriteSpec<'_>> = items
            .iter()
            .map(|(n, d, s, data)| TensorWriteSpec {
                name: n.as_str(),
                dtype: d.as_str(),
                shape: s.as_slice(),
                data: data.as_slice(),
            })
            .collect();
        let path = base_dir.join(shard_name);
        write_safetensors_file(&path, &specs).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        }
    }

    let index_json = serde_json::json!({
        "metadata": { "format": "pt" },
        "weight_map": weight_map,
    });
    let idx_path = base_dir.join("model.safetensors.index.json");
    fs::write(&idx_path, serde_json::to_vec_pretty(&index_json).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&idx_path, fs::Permissions::from_mode(0o444)).unwrap();
    }
}

impl TestEnv {
    pub fn new(tag: &str) -> Self {
        let nonce = hex_lower(&random_bytes_32()[..6]);
        let root = std::env::temp_dir().join(format!("alex-expert-test-{tag}-{nonce}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let base_dir = root.join("base_hf");
        let store_dir = root.join("store");
        let anchor_dir = root.join("external_anchor");
        let anchor_path = anchor_dir.join("channel.anchor.json");
        let pub_path = root.join("keys").join("pub.json");
        let sec_path = root.join("keys").join("sec.key");

        create_synthetic_mini_base(&base_dir, 42);
        let (pub_bytes, sec_bytes) = shared_keypair_bytes();
        fs::create_dir_all(pub_path.parent().unwrap()).unwrap();
        fs::write(&pub_path, pub_bytes).unwrap();
        write_private_atomic(&sec_path, sec_bytes).unwrap();
        let pub_file = load_public_key_file(&pub_path).unwrap();
        ChannelAnchor::init(
            &anchor_path,
            pub_file.publisher_pks,
            TEST_CHANNEL,
            Some(&store_dir),
        )
        .unwrap();

        let admit_report = admit_base(&base_dir, TEST_ADAPTER, &store_dir, false).unwrap();
        let base_root = alex_expert::statement::decode_hex_32(&admit_report.base_root).unwrap();

        Self {
            root,
            base_dir,
            store_dir,
            anchor_dir,
            anchor_path,
            pub_path,
            sec_path,
            base_root,
            base_root_hex: admit_report.base_root,
        }
    }

    pub fn pack_slot_release(
        &self,
        name: &str,
        seq: u64,
        prev: Option<[u8; 32]>,
        slots: Vec<(u32, u32, PathBuf)>,
        not_before: u64,
        expires: u64,
    ) -> (PathBuf, PackReport) {
        let out_dir = self.root.join("releases_in").join(name);
        let report = pack_release(&PackOptions {
            base_dir: self.base_dir.clone(),
            store_dir: self.store_dir.clone(),
            base_root: Some(self.base_root),
            adapter_id: TEST_ADAPTER.into(),
            slots,
            channel: TEST_CHANNEL.into(),
            seq,
            prev_release_digest: prev,
            not_before,
            expires,
            sign_key_file: self.sec_path.clone(),
            out_dir: out_dir.clone(),
        })
        .unwrap();
        (out_dir, report)
    }
}

pub fn snapshot_dir_files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().to_string_lossy().to_string();
            map.insert(name, fs::read(entry.path()).unwrap());
        }
    }
    map
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let s = entry.path();
        let d = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&s, &d);
        } else {
            fs::copy(&s, &d).unwrap();
        }
    }
}

/// Flip one bit inside `blobs/sha256/<hex>` for the given OCI layer index (`0=statement, 1=plan, 2+=payload`).
/// If `recompute_manifest` is true, simulates an attacker updating manifest.json + index.json
/// SHA-256 descriptors without possessing the publisher's PQC secret key.
pub fn tamper_oci_layer_flip_bit(
    release_dir: &Path,
    layer_idx: usize,
    byte_offset: usize,
    recompute_manifest: bool,
) {
    let index_path = release_dir.join("index.json");
    let mut index: OciIndex = serde_json::from_slice(&fs::read(&index_path).unwrap()).unwrap();
    let old_m_hex = index.manifests[0]
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let blobs = release_dir.join("blobs").join("sha256");
    let mut manifest: OciManifest =
        serde_json::from_slice(&fs::read(blobs.join(&old_m_hex)).unwrap()).unwrap();

    let layer_hex = manifest.layers[layer_idx]
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let layer_path = blobs.join(&layer_hex);
    let mut bytes = fs::read(&layer_path).unwrap();
    let idx = byte_offset.min(bytes.len() - 1);
    bytes[idx] ^= 0x01;

    if !recompute_manifest {
        fs::write(&layer_path, &bytes).unwrap();
        return;
    }

    let new_layer_sha = sha256_bytes(&bytes);
    let new_layer_hex = hex_lower(&new_layer_sha);
    fs::write(blobs.join(&new_layer_hex), &bytes).unwrap();
    manifest.layers[layer_idx].digest = format_sha256_digest(&new_layer_sha);
    manifest.layers[layer_idx].size = bytes.len() as u64;

    // If layer 0 (statement) changed, also update config.statement_digest to test pure PQC signature failure!
    if layer_idx == 0 {
        let cfg_hex = manifest
            .config
            .digest
            .strip_prefix("sha256:")
            .unwrap()
            .to_string();
        let mut cfg_val: serde_json::Value =
            serde_json::from_slice(&fs::read(blobs.join(&cfg_hex)).unwrap()).unwrap();
        cfg_val["statement_digest"] = serde_json::Value::String(manifest.layers[0].digest.clone());
        cfg_val["statement_size"] = serde_json::Value::from(bytes.len() as u64);
        let new_cfg_bytes = serde_json::to_vec_pretty(&cfg_val).unwrap();
        let new_cfg_sha = sha256_bytes(&new_cfg_bytes);
        let new_cfg_hex = hex_lower(&new_cfg_sha);
        fs::write(blobs.join(&new_cfg_hex), &new_cfg_bytes).unwrap();
        manifest.config.digest = format_sha256_digest(&new_cfg_sha);
        manifest.config.size = new_cfg_bytes.len() as u64;
    }

    let new_m_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
    let new_m_sha = sha256_bytes(&new_m_bytes);
    let new_m_hex = hex_lower(&new_m_sha);
    fs::write(blobs.join(&new_m_hex), &new_m_bytes).unwrap();
    index.manifests[0].digest = format_sha256_digest(&new_m_sha);
    index.manifests[0].size = new_m_bytes.len() as u64;
    fs::write(&index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
}
