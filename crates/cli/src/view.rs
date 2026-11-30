//! JSON 输出的全局变换：`--page-size`/`--page` 分页，`--changed` 只看变化。
//! 都在 `--fields` 挑完字段之后做。

use std::{
  collections::{BTreeMap, HashMap, HashSet},
  io::Write,
  path::{Path, PathBuf},
  sync::atomic::{AtomicU64, Ordering},
  time::{Duration, SystemTime},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wharf_api_types::ApiError;

const MAX_CACHE_FILES: usize = 200;
const MAX_CACHE_BYTES: u64 = 16 << 20;
const STALE_TMP_AGE: Duration = Duration::from_secs(600);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct Settings {
  page: Option<(usize, usize)>,
  /// 上次结果的缓存文件。
  changed: Option<(String, PathBuf)>,
  include_volatile: bool,
}

static SETTINGS: std::sync::OnceLock<Settings> =
  std::sync::OnceLock::new();

pub fn canonical_cache_digest(
  core_url: &str,
  cmd_path: &[&str],
  args: &BTreeMap<String, Vec<String>>,
) -> String {
  let normalized_url = core_url.trim().trim_end_matches('/');
  let payload = json!({
    "url": normalized_url,
    "cmd": cmd_path.join(" "),
    "args": args,
  });
  let digest =
    hex::encode(Sha256::digest(payload.to_string().as_bytes()));
  digest[..16].to_string()
}

/// `--changed` 缓存键定位参数。
pub struct ChangedKey<'a> {
  pub cursor: &'a str,
  pub url: &'a str,
  pub cmd_path: &'a [&'a str],
  pub args: &'a BTreeMap<String, Vec<String>>,
}

/// 根据规范化的控制面 URL、命令路径与参数表设置 `--changed` 缓存文件。
pub fn set(
  page: Option<(usize, usize)>,
  changed_key: Option<ChangedKey<'_>>,
  include_volatile: bool,
) {
  let changed = changed_key.map(|key| {
    let digest =
      canonical_cache_digest(key.url, key.cmd_path, key.args);
    let path = cache_dir()
      .join("changed")
      .join(key.cursor)
      .join(format!("{digest}.json"));
    (key.cursor.to_string(), path)
  });
  let _ = SETTINGS.set(Settings {
    page,
    changed,
    include_volatile,
  });
}

/// `~/.cache/wharf`（或 `$XDG_CACHE_HOME/wharf`）。
pub fn cache_dir() -> PathBuf {
  std::env::var_os("XDG_CACHE_HOME")
    .map(PathBuf::from)
    .or_else(|| {
      std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".cache"))
    })
    .unwrap_or_else(|| PathBuf::from("."))
    .join("wharf")
}

pub fn apply(value: Value) -> Result<Value, ApiError> {
  let Some(s) = SETTINGS.get() else {
    return Ok(value);
  };
  let value = match s.page {
    Some((size, page)) => paginate(value, size, page)?,
    None => value,
  };
  Ok(match &s.changed {
    Some((cursor, path)) => {
      changed(value, path, cursor, s.include_volatile)
    }
    None => value,
  })
}

fn paginate(
  value: Value,
  size: usize,
  page: usize,
) -> Result<Value, ApiError> {
  if size == 0 || page == 0 {
    return Err(ApiError::invalid("页码和每页项数必须大于 0"));
  }
  let (mut object, key, nested) = match value {
    Value::Array(items) => (
      serde_json::Map::from_iter([(
        "items".into(),
        Value::Array(items),
      )]),
      "items".to_string(),
      false,
    ),
    Value::Object(object) => {
      let keys: Vec<_> = object
        .iter()
        .filter(|(_, value)| value.is_array())
        .map(|(key, _)| key)
        .collect();
      let known: Vec<_> = keys
        .iter()
        .copied()
        .filter(|key| {
          [
            "items",
            "entries",
            "events",
            "runs",
            "snapshots",
            "records",
            "commands",
            "logs",
            "reports",
            "rows",
            "matches",
            "groups",
          ]
          .contains(&key.as_str())
        })
        .collect();
      let key = match (known.as_slice(), keys.as_slice()) {
        ([key], _) | ([], [key]) => (*key).clone(),
        _ => return Err(pagination_error()),
      };
      (object, key, true)
    }
    _ => return Err(pagination_error()),
  };
  let Some(Value::Array(items)) = object.remove(&key) else {
    return Err(pagination_error());
  };
  let total = items.len();
  let pages = total.div_ceil(size).max(1);
  let mut pagination = json!({ "total": total, "page": page, "page_size": size, "pages": pages, "has_more": page < pages });
  if nested {
    pagination["field"] = json!(key);
  }
  object.insert(
    key,
    Value::Array(
      items
        .into_iter()
        .skip((page - 1).saturating_mul(size))
        .take(size)
        .collect(),
    ),
  );
  object.insert("pagination".into(), pagination);
  Ok(Value::Object(object))
}

fn pagination_error() -> ApiError {
  ApiError::invalid("当前输出不是单个列表，无法直接分页")
    .with_hint("用 --fields 选中一个列表，或改用具体的列表命令")
}

fn without_volatile(mut value: Value) -> Value {
  match &mut value {
    Value::Object(map) => {
      for key in [
        "rtt_ms",
        "last_seen",
        "clock_offset_ms",
        "observed_at",
        "checked_at",
        "elapsed_ms",
        "waited_secs",
        "expires_in_secs",
      ] {
        map.remove(key);
      }
      for value in map.values_mut() {
        *value = without_volatile(std::mem::take(value));
      }
    }
    Value::Array(items) => {
      for value in items {
        *value = without_volatile(std::mem::take(value));
      }
    }
    _ => {}
  }
  value
}

fn write_private_atomic(
  path: &Path,
  bytes: &[u8],
) -> std::io::Result<()> {
  if let Some(dir) = path.parent() {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(
        dir,
        std::fs::Permissions::from_mode(0o700),
      );
      if let Some(root) = dir.parent() {
        let _ = std::fs::set_permissions(
          root,
          std::fs::Permissions::from_mode(0o700),
        );
      }
    }
  }
  let dir = path.parent().unwrap_or_else(|| Path::new("."));
  let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let tmp = dir
    .join(format!(".wharf-changed-{}-{seq}.tmp", std::process::id()));
  let mut opts = std::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  let res = (|| -> std::io::Result<()> {
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.flush()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
  })();
  if res.is_err() {
    let _ = std::fs::remove_file(&tmp);
  }
  res
}

fn prune_cache_root(root: &Path, max_files: usize, max_bytes: u64) {
  let Ok(entries) = std::fs::read_dir(root) else {
    return;
  };
  let now = SystemTime::now();
  let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
  let mut subdirs: Vec<PathBuf> = Vec::new();
  let collect_dir =
    |dir: &Path, files: &mut Vec<(SystemTime, u64, PathBuf)>| {
      let Ok(rd) = std::fs::read_dir(dir) else {
        return;
      };
      for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() {
          continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".tmp") {
          if now.duration_since(mtime).unwrap_or_default()
            >= STALE_TMP_AGE
          {
            let _ = std::fs::remove_file(&path);
          }
          continue;
        }
        if name.ends_with(".json") {
          files.push((mtime, meta.len(), path));
        }
      }
    };
  collect_dir(root, &mut files);
  for entry in entries.flatten() {
    let path = entry.path();
    if path.is_dir() {
      collect_dir(&path, &mut files);
      subdirs.push(path);
    }
  }
  let mut total_bytes: u64 =
    files.iter().map(|(_, len, _)| *len).sum();
  if files.len() > max_files || total_bytes > max_bytes {
    files.sort_by_key(|(mtime, _, path)| (*mtime, path.clone()));
    let mut count = files.len();
    for (_, len, path) in files {
      if count <= max_files && total_bytes <= max_bytes {
        break;
      }
      if std::fs::remove_file(&path).is_ok() {
        count = count.saturating_sub(1);
        total_bytes = total_bytes.saturating_sub(len);
      }
    }
  }
  for dir in subdirs {
    if std::fs::read_dir(&dir)
      .ok()
      .is_some_and(|mut it| it.next().is_none())
    {
      let _ = std::fs::remove_dir(&dir);
    }
  }
}

fn changed(
  value: Value,
  path: &PathBuf,
  cursor: &str,
  include_volatile: bool,
) -> Value {
  let before = std::fs::read_to_string(path)
    .ok()
    .and_then(|t| serde_json::from_str::<Value>(&t).ok());
  let _ = write_private_atomic(path, value.to_string().as_bytes());
  if let Some(root) = path.parent().and_then(Path::parent) {
    prune_cache_root(root, MAX_CACHE_FILES, MAX_CACHE_BYTES);
  }
  match before {
    None => json!({
      "first_run": true,
      "cursor": cursor,
      "changes": [{"path": "", "before": null, "after": value}],
    }),
    Some(before) => {
      let mut out = Vec::new();
      if include_volatile {
        diff("", &before, &value, &mut out);
      } else {
        diff(
          "",
          &without_volatile(before),
          &without_volatile(value),
          &mut out,
        );
      }
      json!({ "first_run": false, "cursor": cursor, "changes": out })
    }
  }
}

/// 列表里的对象按这些字段对齐，存在重名时自动补充复合区分字段，仍不唯一则退回按位置。
const KEYS: [&str; 5] =
  ["name", "hostname", "id", "plan_id", "run_id"];
const DISAMBIGUATORS: [&str; 6] =
  ["server", "kind", "container", "host", "port", "service"];

fn scalar_field(v: &Value, key: &str) -> Option<String> {
  v.get(key).and_then(|x| match x {
    Value::String(s) if !s.is_empty() => Some(s.clone()),
    Value::Number(n) => Some(n.to_string()),
    _ => None,
  })
}

fn item_key(v: &Value) -> Option<(&'static str, String)> {
  KEYS.iter().find_map(|k| Some((*k, scalar_field(v, k)?)))
}

fn all_unique(keys: &[String]) -> bool {
  let mut seen = HashSet::with_capacity(keys.len());
  keys.iter().all(|k| seen.insert(k.as_str()))
}

fn array_alignment_keys(
  x: &[Value],
  y: &[Value],
) -> Option<(Vec<String>, Vec<String>)> {
  // 1) 单主键在 x、y 各自内部均严格唯一时直接按单主键对齐。
  let single = |list: &[Value]| -> Option<Vec<String>> {
    list
      .iter()
      .map(|v| item_key(v).map(|(k, id)| format!("{k}={id}")))
      .collect()
  };
  let (sx, sy) = (single(x)?, single(y)?);
  if all_unique(&sx) && all_unique(&sy) {
    return Some((sx, sy));
  }
  // 2) 存在同名项（如每台机器一条 wharf-agent）时拼接辅助标量字段消歧。
  let composite = |list: &[Value]| -> Option<Vec<String>> {
    list
      .iter()
      .map(|v| {
        let (k, id) = item_key(v)?;
        let mut parts = vec![format!("{k}={id}")];
        for extra in DISAMBIGUATORS {
          if extra == k {
            continue;
          }
          if let Some(val) = scalar_field(v, extra) {
            parts.push(format!("{extra}={val}"));
          }
        }
        Some(parts.join(","))
      })
      .collect()
  };
  let (cx, cy) = (composite(x)?, composite(y)?);
  if all_unique(&cx) && all_unique(&cy) {
    return Some((cx, cy));
  }
  None
}

fn join(path: &str, seg: &str) -> String {
  if path.is_empty() {
    seg.to_string()
  } else {
    format!("{path}.{seg}")
  }
}

pub fn diff(path: &str, a: &Value, b: &Value, out: &mut Vec<Value>) {
  if a == b {
    return;
  }
  let change =
    |out: &mut Vec<Value>, p: String, x: &Value, y: &Value| {
      out.push(json!({"path": p, "before": x, "after": y}));
    };
  match (a, b) {
    (Value::Object(x), Value::Object(y)) => {
      for (k, va) in x {
        diff(
          &join(path, k),
          va,
          y.get(k).unwrap_or(&Value::Null),
          out,
        );
      }
      for (k, vb) in y.iter().filter(|(k, _)| !x.contains_key(*k)) {
        diff(&join(path, k), &Value::Null, vb, out);
      }
    }
    (Value::Array(x), Value::Array(y)) => {
      let Some((kx, ky)) = array_alignment_keys(x, y) else {
        for i in 0..x.len().max(y.len()) {
          diff(
            &format!("{path}[{i}]"),
            x.get(i).unwrap_or(&Value::Null),
            y.get(i).unwrap_or(&Value::Null),
            out,
          );
        }
        return;
      };
      let y_map: HashMap<&str, &Value> = ky
        .iter()
        .zip(y.iter())
        .map(|(k, v)| (k.as_str(), v))
        .collect();
      let x_set: HashSet<&str> =
        kx.iter().map(String::as_str).collect();
      for (k, va) in kx.iter().zip(x.iter()) {
        let vb =
          y_map.get(k.as_str()).copied().unwrap_or(&Value::Null);
        diff(&format!("{path}[{k}]"), va, vb, out);
      }
      for (k, vb) in ky.iter().zip(y.iter()) {
        if !x_set.contains(k.as_str()) {
          change(out, format!("{path}[{k}]"), &Value::Null, vb);
        }
      }
    }
    _ => change(out, path.to_string(), a, b),
  }
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  #[test]
  fn paginates_log_rows_without_slicing_columns() {
    let v = super::paginate(
      json!({"columns":["status"],"rows":[{"status":500},{"status":502}]}),
      1,
      2,
    ).unwrap();
    assert_eq!(v["rows"], json!([{"status":502}]));
    assert_eq!(v["columns"], json!(["status"]));
    assert_eq!(v["pagination"]["total"], 2);
  }

  #[test]
  fn diffs_lists_by_name() {
    let a = json!([{"name": "a", "s": 1}, {"name": "b", "s": 1}]);
    let b = json!([{"name": "b", "s": 2}, {"name": "c", "s": 1}]);
    let mut out = Vec::new();
    super::diff("", &a, &b, &mut out);
    let paths: Vec<&str> =
      out.iter().map(|c| c["path"].as_str().unwrap()).collect();
    assert_eq!(paths, ["[name=a]", "[name=b].s", "[name=c]"]);
    assert_eq!(out[0]["after"], json!(null));
    assert_eq!(out[1]["before"], json!(1));
  }

  #[test]
  fn named_cursor_ignores_volatile_fields_by_default() {
    let cache = tempfile::tempdir().unwrap();
    let first = cache.path().join("first.json");
    let second = cache.path().join("second.json");
    let before = json!({"name": "s1", "rtt_ms": 1});
    let after = json!({"name": "s1", "rtt_ms": 2});
    assert_eq!(
      super::changed(before, &first, "first", false)["first_run"],
      true
    );
    let diff = super::changed(after.clone(), &first, "first", false);
    assert_eq!(diff["changes"], json!([]));
    assert_eq!(diff["cursor"], "first");
    assert_eq!(
      super::changed(after, &second, "second", false)["first_run"],
      true
    );
  }

  #[test]
  fn paginates_top_level_list() {
    let v = super::paginate(
      json!({"entries": [1, 2, 3, 4, 5], "matched": 5}),
      2,
      2,
    )
    .unwrap();
    assert_eq!(v["entries"], json!([3, 4]));
    assert_eq!(v["pagination"]["total"], 5);
  }

  #[test]
  fn changed_diff_handles_duplicate_names_url_cache_key_and_eviction()
  {
    // 1) 同名项（如两台机器各自的 wharf-agent）通过复合键准确对齐，不发生 find() 错位。
    let a = json!([
      {"name": "wharf-agent", "server": "s1", "mem": 100},
      {"name": "wharf-agent", "server": "s2", "mem": 200},
    ]);
    let b = json!([
      {"name": "wharf-agent", "server": "s2", "mem": 250},
      {"name": "wharf-agent", "server": "s1", "mem": 100},
    ]);
    let mut out = Vec::new();
    super::diff("", &a, &b, &mut out);
    assert_eq!(out.len(), 1, "out={out:?}");
    assert_eq!(
      out[0]["path"],
      json!("[name=wharf-agent,server=s2].mem")
    );
    assert_eq!(out[0]["before"], json!(200));
    assert_eq!(out[0]["after"], json!(250));

    // 2) 完全重名且无辅助区分字段时安全回落按位置 diff。
    let d1 =
      json!([{"name": "dup", "v": 1}, {"name": "dup", "v": 2}]);
    let d2 =
      json!([{"name": "dup", "v": 1}, {"name": "dup", "v": 3}]);
    let mut dup_out = Vec::new();
    super::diff("", &d1, &d2, &mut dup_out);
    assert_eq!(dup_out.len(), 1);
    assert_eq!(dup_out[0]["path"], json!("[1].v"));

    // 3) 缓存键包含规范控制面 URL，且对参数顺序无关。
    let args1 = std::collections::BTreeMap::from([
      ("server".into(), vec!["s1".into()]),
      ("status".into(), vec!["running".into()]),
    ]);
    let args2 = std::collections::BTreeMap::from([
      ("status".into(), vec!["running".into()]),
      ("server".into(), vec!["s1".into()]),
    ]);
    let h1 = super::canonical_cache_digest(
      "https://core-a.example.test/",
      &["service", "list"],
      &args1,
    );
    let h2 = super::canonical_cache_digest(
      "https://core-a.example.test",
      &["service", "list"],
      &args2,
    );
    let h3 = super::canonical_cache_digest(
      "https://core-b.example.test",
      &["service", "list"],
      &args1,
    );
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);

    // 4) 原子写权限 0600 + 缓存目录淘汰上限。
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("changed");
    for i in 0..5 {
      let p = root.join("cur").join(format!("f{i}.json"));
      super::write_private_atomic(&p, b"{\"ok\":true}").unwrap();
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        let mode =
          std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
      }
    }
    super::prune_cache_root(&root, 2, 1024 * 1024);
    let remaining: Vec<_> = std::fs::read_dir(root.join("cur"))
      .unwrap()
      .flatten()
      .collect();
    assert_eq!(remaining.len(), 2);
  }
}
