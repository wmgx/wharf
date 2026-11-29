//! 服务、服务器、域名和集群全局备忘命令。

use std::{
  io::Read,
  path::{Path, PathBuf},
};

use clap::Args;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{GlobalNoteRequest, GlobalNoteView},
  view::RouteView,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

const MAX_NOTE_FILE_BYTES: u64 = 256 * 1024;

#[derive(Args)]
pub struct NoteArgs {
  /// 备注文本，传空字符串清除。
  #[arg(conflicts_with = "clear")]
  note: Option<String>,
  /// 清除备注。
  #[arg(long, visible_alias = "off")]
  clear: bool,
  /// 只预览会改什么，不执行。
  #[arg(long)]
  dry_run: bool,
}

pub async fn run(
  c: &Client,
  kind: &str,
  name: &str,
  args: NoteArgs,
  j: bool,
) -> CliResult<()> {
  let normalized;
  let name = if kind == "route" {
    normalized = wharf_api_types::normalize_host(name);
    &normalized
  } else {
    name
  };
  let name_segment = seg(name);
  let (target, path) = match kind {
    "service" => (
      format!("/api/services/{name_segment}"),
      format!("/api/services/{name_segment}/note"),
    ),
    "server" => (
      format!("/api/servers/{name_segment}"),
      format!("/api/servers/{name_segment}/note"),
    ),
    _ => (
      "/api/routes".into(),
      format!("/api/routes/{name_segment}/note"),
    ),
  };
  let (note, _) = wharf_api_types::split_note(
    args.note.as_deref().unwrap_or_default(),
  );
  let read_only = args.note.is_none() && !args.clear;
  if read_only && args.dry_run {
    return Err(
      ApiError::invalid("--dry-run 需要提供备注内容或 --clear")
        .into(),
    );
  }
  if read_only || args.dry_run {
    let (mut before, mut has_sealed) = if kind == "route" {
      let routes: Vec<RouteView> = c.get(&target).await?;
      let route = routes
        .into_iter()
        .find(|r| r.spec.hostname == name)
        .ok_or_else(|| {
          ApiError::not_found(format!("域名 {name} 不存在"))
            .with_hint("用 wharf route list 查看现有域名")
        })?;
      (route.note, route.has_sealed_note)
    } else {
      let value: Value = c.get(&target).await?;
      (
        value["note"].as_str().map(str::to_string),
        value["has_sealed_note"].as_bool().unwrap_or(false),
      )
    };
    wharf_api_types::filter_note(&mut before, &mut has_sealed, false);
    if read_only {
      out(
        j,
        &json!({"target": format!("{kind}/{name}"), "note": before, "has_sealed_note": has_sealed}),
        |_| {
          println!("{}", before.as_deref().unwrap_or("没有备注"));
          if has_sealed {
            println!("（含页面加密私密内容）");
          }
        },
      );
      return Ok(());
    }
    let after = (!note.is_empty()).then_some(note);
    return crate::preview::show(
      j,
      &format!("{kind}/{name}"),
      &json!({"note": before}),
      &json!({"note": after, "sealed_preserved": has_sealed}),
    );
  }
  let value: Value = c.put(&path, &json!({"note": note})).await?;
  out(j, &value, |_| println!("已保存 {name} 的备注"));
  Ok(())
}

#[derive(Args)]
pub struct GlobalNoteArgs {
  /// 备忘正文，不传正文且不加 --file/--clear 时查看当前全局备忘。
  #[arg(conflicts_with_all = ["clear", "file"])]
  note: Option<String>,
  /// 从文件读取正文（传 - 从标准输入读取）。
  #[arg(short = 'f', long, conflicts_with = "clear")]
  file: Option<PathBuf>,
  /// 在现有公开正文末尾追加一段（空行分隔），不覆盖原内容。
  #[arg(long, conflicts_with = "clear")]
  append: bool,
  /// 清除公开全局备忘（保留页面加密私密内容）。
  #[arg(long, visible_alias = "off")]
  clear: bool,
  /// 只预览会改什么，不执行。
  #[arg(long)]
  dry_run: bool,
}

fn read_note_file(path: &Path) -> CliResult<String> {
  let mut buf = Vec::new();
  if path.as_os_str() == "-" {
    std::io::stdin()
      .take(MAX_NOTE_FILE_BYTES + 1)
      .read_to_end(&mut buf)
      .map_err(|e| {
        ApiError::invalid(format!("读取标准输入失败：{e}"))
      })?;
  } else {
    let file = std::fs::File::open(path).map_err(|e| {
      ApiError::invalid(format!("打不开文件 {}：{e}", path.display()))
    })?;
    file
      .take(MAX_NOTE_FILE_BYTES + 1)
      .read_to_end(&mut buf)
      .map_err(|e| {
        ApiError::invalid(format!(
          "读取文件 {} 失败：{e}",
          path.display()
        ))
      })?;
  }
  if buf.len() as u64 > MAX_NOTE_FILE_BYTES {
    return Err(
      ApiError::invalid("输入内容超过 256 KiB 上限").into(),
    );
  }
  String::from_utf8(buf).map_err(|_| {
    ApiError::invalid("输入内容不是有效的 UTF-8 文本").into()
  })
}

fn preview_global_after(
  before: Option<&str>,
  plain: &str,
  append: bool,
) -> Option<String> {
  if append {
    match before.map(str::trim).filter(|s| !s.is_empty()) {
      Some(old) => Some(format!("{old}\n\n{plain}")),
      None => (!plain.is_empty()).then(|| plain.to_string()),
    }
  } else {
    (!plain.is_empty()).then(|| plain.to_string())
  }
}

fn print_global_note(view: &GlobalNoteView) {
  println!("{}", view.note.as_deref().unwrap_or("没有全局备忘"));
  if view.has_sealed_note {
    println!("（含页面加密私密内容）");
  }
}

pub async fn run_global(
  c: &Client,
  args: GlobalNoteArgs,
  j: bool,
) -> CliResult<()> {
  let read_only =
    args.note.is_none() && args.file.is_none() && !args.clear;
  if read_only {
    if args.append {
      return Err(
        ApiError::invalid("--append 需要提供备忘内容或 --file")
          .into(),
      );
    }
    if args.dry_run {
      return Err(
        ApiError::invalid(
          "--dry-run 需要提供备忘内容、--file 或 --clear",
        )
        .into(),
      );
    }
    let mut view: GlobalNoteView = c.get("/api/note").await?;
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      false,
    );
    out(j, &view, print_global_note);
    return Ok(());
  }

  let raw = if args.clear {
    String::new()
  } else if let Some(path) = args.file.as_deref() {
    read_note_file(path)?
  } else {
    args.note.unwrap_or_default()
  };
  let (plain, _) = wharf_api_types::split_note(&raw);
  if args.append && plain.is_empty() {
    return Err(
      ApiError::invalid("--append 需要非空的公开备忘内容").into(),
    );
  }

  if args.dry_run {
    let mut current: GlobalNoteView = c.get("/api/note").await?;
    wharf_api_types::filter_note(
      &mut current.note,
      &mut current.has_sealed_note,
      false,
    );
    let after = preview_global_after(
      current.note.as_deref(),
      &plain,
      args.append,
    );
    return crate::preview::show(
      j,
      "note/global",
      &json!({"note": current.note}),
      &json!({
        "note": after,
        "sealed_preserved": current.has_sealed_note,
      }),
    );
  }

  let mut saved: GlobalNoteView = c
    .put(
      "/api/note",
      &GlobalNoteRequest {
        note: plain,
        append: args.append,
      },
    )
    .await?;
  wharf_api_types::filter_note(
    &mut saved.note,
    &mut saved.has_sealed_note,
    false,
  );
  out(j, &saved, |view| {
    if view.note.is_some() {
      println!("已保存全局备忘");
    } else {
      println!("已清除全局备忘");
    }
    if view.has_sealed_note {
      println!("（已保留页面加密私密内容）");
    }
  });
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::client::CliError;
  use wharf_api_types::ErrorCode;

  #[test]
  fn global_note_preview_and_file_reader() {
    assert_eq!(
      preview_global_after(Some("旧内容"), "新段落", true).as_deref(),
      Some("旧内容\n\n新段落")
    );
    assert_eq!(
      preview_global_after(None, "首段", true).as_deref(),
      Some("首段")
    );
    assert_eq!(preview_global_after(Some("旧内容"), "", false), None);

    let dir = tempfile::tempdir().unwrap();
    let ok_path = dir.path().join("note.txt");
    std::fs::write(&ok_path, "集群经验\n第二行").unwrap();
    assert_eq!(read_note_file(&ok_path).unwrap(), "集群经验\n第二行");

    let big_path = dir.path().join("big.txt");
    std::fs::write(
      &big_path,
      vec![b'a'; (MAX_NOTE_FILE_BYTES + 1) as usize],
    )
    .unwrap();
    let err = read_note_file(&big_path).unwrap_err();
    let CliError::Api(api_err) = err else {
      panic!("应返回参数错误");
    };
    assert_eq!(api_err.code, ErrorCode::InvalidInput);
  }
}
