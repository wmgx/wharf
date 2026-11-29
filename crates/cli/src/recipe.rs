//! 应用配方命令：`wharf recipe`（29-3）。

use std::{
  collections::BTreeMap,
  io::Read,
  path::{Path, PathBuf},
};

use clap::Subcommand;
use serde_json::Value;
use wharf_api_types::{
  ApiError,
  plan::Plan,
  recipe::{
    DeployRecipeRequest, ExtractRecipeRequest, RECIPE_FORMAT_VERSION,
    RecipeExportView, RecipeSource, RecipeSpec, RecipeSummary,
    RecipeView, SaveRecipeRequest,
  },
  split_note, validate_name,
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{apply_prepared_plan, out},
  plan_cmd::brief_path,
  preview, print,
};

const MAX_RECIPE_FILE_BYTES: u64 = 512 * 1024;
const MAX_DEPLOY_FILE_BYTES: u64 = 64 * 1024;

#[derive(Subcommand)]
pub enum RecipeCmd {
  /// 列出已保存的应用配方。
  List {
    /// 按标签筛选。
    #[arg(long)]
    tag: Option<String>,
    /// 按名称、标题、简介、镜像或备忘关键词筛选。
    #[arg(long)]
    q: Option<String>,
    /// 返回条数上限（1 到 200）。
    #[arg(long, default_value_t = 100)]
    limit: usize,
  },
  /// 查看配方详情（来源、端口、托管卷、变量/密钥占位符、路由建议与备忘）。
  Show { name: String },
  /// 从已部署跑通的服务提炼脱敏应用配方（绝不保存明文密钥、真实域名或文件正文）。
  Extract {
    /// 源服务名。
    service: String,
    /// 目标配方名（省略时与源服务同名）。
    #[arg(long)]
    name: Option<String>,
    /// 配方展示标题。
    #[arg(long)]
    title: Option<String>,
    /// 配方简短说明。
    #[arg(long)]
    description: Option<String>,
    /// 附加标签，可重复。
    #[arg(long = "add-tag")]
    add_tag: Vec<String>,
    /// 已存在同名配方时覆盖更新。
    #[arg(long)]
    overwrite: bool,
    /// 只预览提炼结果与脱敏提示，不写入控制面。
    #[arg(long)]
    dry_run: bool,
  },
  /// 编辑配方的标题、说明、标签或备忘（不传修改参数时只读查看）。
  Edit {
    name: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    description: Option<String>,
    /// 替换配方备忘正文。
    #[arg(long, conflicts_with_all = ["note_file", "clear_note"])]
    note: Option<String>,
    /// 从文件读取备忘正文（传 `-` 读标准输入）。
    #[arg(long, conflicts_with_all = ["note", "clear_note"])]
    note_file: Option<PathBuf>,
    /// 清空配方备忘。
    #[arg(long, conflicts_with_all = ["note", "note_file"])]
    clear_note: bool,
    /// 增加标签，可重复。
    #[arg(long = "add-tag")]
    add_tag: Vec<String>,
    /// 移除标签，可重复。
    #[arg(long = "rm-tag")]
    rm_tag: Vec<String>,
    /// 只预览差异，不写入。
    #[arg(long)]
    dry_run: bool,
  },
  /// 删除应用配方。
  Rm {
    name: String,
    /// 只预览，不删除。
    #[arg(long)]
    dry_run: bool,
  },
  /// 导出配方为中立 TOML 文件（格式版本 1）。
  Export {
    name: String,
    /// 输出文件路径（省略时输出到标准输出）。
    #[arg(short, long)]
    output: Option<PathBuf>,
  },
  /// 从 TOML 文件（或 `-` 标准输入）导入应用配方。
  Import {
    /// 配方 TOML 路径（传 `-` 从标准输入读取）。
    #[arg(short = 'f', long)]
    file: PathBuf,
    /// 覆盖导入后的配方名称。
    #[arg(long)]
    name: Option<String>,
    /// 同名配方已存在时覆盖更新。
    #[arg(long)]
    overwrite: bool,
    /// 只校验并预览差异，不写入控制面。
    #[arg(long)]
    dry_run: bool,
  },
  /// 基于配方生成标准部署计划（默认只出计划，加 `--apply` 立即执行）。
  Deploy {
    /// 配方名。
    recipe: String,
    /// 目标服务器名。
    #[arg(long)]
    server: String,
    /// 新建服务名。
    #[arg(long)]
    name: String,
    /// 模板变量赋值 `KEY=VALUE`，可重复。
    #[arg(long = "var")]
    vars: Vec<String>,
    /// 密钥映射 `KEY=WHARF_SECRET_NAME`，可重复。
    #[arg(long = "secret")]
    secrets: Vec<String>,
    /// 配置文件内容 `/容器/路径=./本地文件`，可重复。
    #[arg(long = "file")]
    files: Vec<String>,
    /// 可选暴露域名：按配方路由接入建议一并生成路由变更。
    #[arg(long)]
    host: Option<String>,
    /// 可选入口网关名（配合 `--host` 使用）。
    #[arg(long)]
    gateway: Option<String>,
    /// 覆盖服务标签，可重复。
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// 跳过新建服务默认值。
    #[arg(long)]
    no_defaults: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

pub async fn run(
  c: &Client,
  cmd: RecipeCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RecipeCmd::List { tag, q, limit } => {
      let path = list_query_path(tag.as_deref(), q.as_deref(), limit);
      let rows: Vec<RecipeSummary> = c.get(&path).await?;
      out(j, &rows, |rows| print_list(rows));
      Ok(())
    }
    RecipeCmd::Show { name } => {
      validate_name("配方", &name)?;
      let path = format!("/api/recipes/{}", seg(&name));
      let view: RecipeView = c.get(&path).await?;
      out(j, &view, print_view);
      Ok(())
    }
    RecipeCmd::Extract {
      service,
      name,
      title,
      description,
      add_tag,
      overwrite,
      dry_run,
    } => {
      let req = ExtractRecipeRequest {
        service,
        name,
        title,
        description,
        tags: add_tag,
        overwrite,
        dry_run,
      };
      let view: RecipeView =
        c.post("/api/recipes/from-service", &req).await?;
      out(j, &view, |v| {
        if dry_run {
          println!("预览（未保存）：配方 {}", v.name);
        } else {
          println!("已提炼并保存配方 {}", v.name);
        }
        print_view(v);
      });
      Ok(())
    }
    RecipeCmd::Edit {
      name,
      title,
      description,
      note,
      note_file,
      clear_note,
      add_tag,
      rm_tag,
      dry_run,
    } => {
      validate_name("配方", &name)?;
      let path = format!("/api/recipes/{}", seg(&name));
      let has_edits = title.is_some()
        || description.is_some()
        || note.is_some()
        || note_file.is_some()
        || clear_note
        || !add_tag.is_empty()
        || !rm_tag.is_empty();
      let current: RecipeView = c.get(&path).await?;
      if !has_edits {
        if dry_run {
          return Err(
            ApiError::invalid("没有指定要修改的字段")
              .with_hint(
                "去掉 --dry-run 只读查看，或传入要修改的选项",
              )
              .into(),
          );
        }
        out(j, &current, print_view);
        return Ok(());
      }
      let mut next = current.spec.clone();
      if let Some(t) = title {
        next.title = t;
      }
      if let Some(d) = description {
        next.description = d;
      }
      if clear_note {
        next.note.clear();
      } else if let Some(n) = note {
        next.note = split_note(&n).0;
      } else if let Some(file) = note_file {
        let text = read_text(&file, MAX_RECIPE_FILE_BYTES)?;
        next.note = split_note(&text).0;
      }
      for tag in &rm_tag {
        next.tags.remove(tag.trim());
      }
      for tag in &add_tag {
        let t = tag.trim();
        if !t.is_empty() {
          next.tags.insert(t.to_string());
        }
      }
      next.validate_and_normalize()?;
      if dry_run {
        let before =
          serde_json::to_value(&current.spec).unwrap_or(Value::Null);
        let after =
          serde_json::to_value(&next).unwrap_or(Value::Null);
        return preview::show(
          j,
          &format!("recipe/{name}"),
          &before,
          &after,
        );
      }
      let updated: RecipeView = c
        .put(
          &path,
          &SaveRecipeRequest {
            spec: next,
            overwrite: true,
          },
        )
        .await?;
      out(j, &updated, print_view);
      Ok(())
    }
    RecipeCmd::Rm { name, dry_run } => {
      validate_name("配方", &name)?;
      let path = format!("/api/recipes/{}", seg(&name));
      if dry_run {
        let before = preview::get_or_null(c, &path).await?;
        return preview::show(
          j,
          &format!("recipe/{name}"),
          &before,
          &Value::Null,
        );
      }
      let res: Value = c.delete(&path).await?;
      out(j, &res, |_| println!("已删除配方 {name}"));
      Ok(())
    }
    RecipeCmd::Export { name, output } => {
      validate_name("配方", &name)?;
      let path = format!("/api/recipes/{}", seg(&name));
      let view: RecipeView = c.get(&path).await?;
      let toml = to_recipe_toml(&view.spec)?;
      let written = if let Some(out_path) = output {
        write_recipe_file(&out_path, &toml)?;
        Some(out_path.display().to_string())
      } else {
        None
      };
      let payload = RecipeExportView {
        name: view.name,
        format_version: view.spec.format_version,
        toml: toml.clone(),
        output: written.clone(),
      };
      if j {
        print::json(&payload);
      } else if let Some(out_path) = written {
        println!("已导出配方到 {out_path}");
      } else {
        print!("{toml}");
      }
      Ok(())
    }
    RecipeCmd::Import {
      file,
      name,
      overwrite,
      dry_run,
    } => {
      let text = read_text(&file, MAX_RECIPE_FILE_BYTES)?;
      let mut spec = parse_recipe_toml(&text)?;
      if let Some(override_name) = name {
        spec.name = override_name;
      }
      spec.validate_and_normalize()?;
      let target = spec.name.clone();
      if dry_run {
        let path = format!("/api/recipes/{}", seg(&target));
        let before = preview::get_or_null(c, &path).await?;
        let before_spec =
          before.get("spec").cloned().unwrap_or(Value::Null);
        let after =
          serde_json::to_value(&spec).unwrap_or(Value::Null);
        return preview::show(
          j,
          &format!("recipe/{target}"),
          &before_spec,
          &after,
        );
      }
      let saved: RecipeView = c
        .post("/api/recipes", &SaveRecipeRequest { spec, overwrite })
        .await?;
      out(j, &saved, |v| {
        println!("已导入配方 {}", v.name);
        print_view(v);
      });
      Ok(())
    }
    RecipeCmd::Deploy {
      recipe,
      server,
      name,
      vars,
      secrets,
      files,
      host,
      gateway,
      tags,
      no_defaults,
      apply,
    } => {
      validate_name("配方", &recipe)?;
      validate_name("服务", &name)?;
      let vars = parse_kv_pairs(&vars, "--var", "KEY=VALUE")?;
      let secrets = parse_kv_pairs(
        &secrets,
        "--secret",
        "KEY=WHARF_SECRET_NAME",
      )?;
      let files = load_deploy_files(&files)?;
      let req = DeployRecipeRequest {
        server,
        service: name,
        vars,
        secrets,
        files,
        host,
        gateway,
        tags,
        no_defaults,
        note: apply.note.clone(),
      };
      let endpoint = format!("/api/recipes/{}/deploy", seg(&recipe));
      let plan: Plan = c
        .post(brief_path(&endpoint, apply.brief).as_ref(), &req)
        .await?;
      apply_prepared_plan(c, plan, apply, j, None).await
    }
  }
}

fn list_query_path(
  tag: Option<&str>,
  q: Option<&str>,
  limit: usize,
) -> String {
  let mut parts = vec![format!("limit={}", limit.clamp(1, 200))];
  if let Some(tag) = tag.map(str::trim).filter(|s| !s.is_empty()) {
    parts.push(format!("tag={}", seg(tag)));
  }
  if let Some(q) = q.map(str::trim).filter(|s| !s.is_empty()) {
    parts.push(format!("q={}", seg(q)));
  }
  format!("/api/recipes?{}", parts.join("&"))
}

fn parse_kv_pairs(
  raw: &[String],
  flag: &str,
  fmt: &str,
) -> CliResult<BTreeMap<String, String>> {
  let mut map = BTreeMap::new();
  for item in raw {
    let (k, v) = item.split_once('=').ok_or_else(|| {
      ApiError::invalid(format!("{flag} 参数 '{item}' 格式不对"))
        .with_hint(format!("写成 {flag} {fmt}"))
    })?;
    let k = k.trim();
    if k.is_empty() {
      return Err(
        ApiError::invalid(format!("{flag} 键名不能为空")).into(),
      );
    }
    map.insert(k.to_string(), v.to_string());
  }
  Ok(map)
}

fn load_deploy_files(
  raw: &[String],
) -> CliResult<BTreeMap<String, String>> {
  let mut out = BTreeMap::new();
  for item in raw {
    let (container_path, local) =
      item.split_once('=').ok_or_else(|| {
        ApiError::invalid(format!("--file 参数 '{item}' 格式不对"))
          .with_hint("写成 --file /容器内路径=./本地文件")
      })?;
    let container_path = container_path.trim();
    if !container_path.starts_with('/') {
      return Err(
        ApiError::invalid(format!(
          "--file 容器路径 '{container_path}' 须以 / 开头"
        ))
        .into(),
      );
    }
    let content = read_text(Path::new(local), MAX_DEPLOY_FILE_BYTES)?;
    out.insert(container_path.to_string(), content);
  }
  Ok(out)
}

fn read_text(path: &Path, max_bytes: u64) -> CliResult<String> {
  let mut buf = Vec::new();
  if path.as_os_str() == "-" {
    std::io::stdin()
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| {
        ApiError::invalid(format!("读取标准输入失败：{e}"))
      })?;
  } else {
    let file = std::fs::File::open(path).map_err(|e| {
      ApiError::invalid(format!("打不开文件 {}：{e}", path.display()))
    })?;
    file
      .take(max_bytes + 1)
      .read_to_end(&mut buf)
      .map_err(|e| {
        ApiError::invalid(format!(
          "读取文件 {} 失败：{e}",
          path.display()
        ))
      })?;
  }
  if buf.len() as u64 > max_bytes {
    return Err(
      ApiError::invalid(format!(
        "输入文件超过 {} KiB 上限",
        max_bytes / 1024
      ))
      .into(),
    );
  }
  String::from_utf8(buf).map_err(|_| {
    ApiError::invalid("输入内容不是有效的 UTF-8 文本").into()
  })
}

fn write_recipe_file(path: &Path, content: &str) -> CliResult<()> {
  if let Ok(meta) = std::fs::symlink_metadata(path)
    && meta.file_type().is_symlink()
  {
    return Err(
      ApiError::invalid(format!(
        "拒绝写入符号链接路径：{}",
        path.display()
      ))
      .into(),
    );
  }
  std::fs::write(path, content).map_err(|e| {
    ApiError::invalid(format!("写入 {} 失败：{e}", path.display()))
      .into()
  })
}

pub(crate) fn to_recipe_toml(spec: &RecipeSpec) -> CliResult<String> {
  let body = toml::to_string_pretty(spec).map_err(|e| {
    ApiError::internal(format!("生成配方 TOML 失败：{e}"))
  })?;
  Ok(format!(
    "# Wharf 应用配方（format_version = {RECIPE_FORMAT_VERSION}）\n\
     # 导入：wharf recipe import -f <文件>\n\
     # 部署：wharf recipe deploy {} --server <服务器> --name <服务名>\n\n{body}",
    spec.name
  ))
}

pub(crate) fn parse_recipe_toml(text: &str) -> CliResult<RecipeSpec> {
  let mut unknown = Vec::new();
  let de = toml::Deserializer::parse(text).map_err(|e| {
    ApiError::invalid(format!("配方 TOML 语法不对：{e}"))
  })?;
  let spec: RecipeSpec =
    serde_ignored::deserialize(de, |p| unknown.push(p.to_string()))
      .map_err(|e| {
      ApiError::invalid(format!("配方 TOML 字段格式不对：{e}"))
    })?;
  if !unknown.is_empty() {
    return Err(
      ApiError::invalid(format!(
        "配方 TOML 含有不认识的字段：{}",
        unknown.join("、")
      ))
      .with_hint("请核对字段拼写或升级 wharf CLI")
      .into(),
    );
  }
  Ok(spec)
}

fn print_list(rows: &[RecipeSummary]) {
  if rows.is_empty() {
    println!("暂无已保存的应用配方");
    return;
  }
  for r in rows {
    let src = r.image.as_deref().unwrap_or(&r.source_kind);
    let title = &r.title;
    let tags = if r.tags.is_empty() {
      String::new()
    } else {
      format!(
        "  [{}]",
        r.tags.iter().cloned().collect::<Vec<_>>().join(",")
      )
    };
    println!(
      "{}  {title}  ({src})  变量:{} 密钥:{}{tags}",
      r.name, r.var_count, r.secret_count
    );
  }
}

fn print_view(view: &RecipeView) {
  let s = &view.spec;
  println!(
    "配方 {}（format_version = {}）{}",
    s.name,
    s.format_version,
    if s.title.is_empty() {
      String::new()
    } else {
      format!(" — {}", s.title)
    }
  );
  if !s.description.is_empty() {
    println!("简介：{}", s.description);
  }
  if !s.tags.is_empty() {
    println!(
      "标签：{}",
      s.tags.iter().cloned().collect::<Vec<_>>().join("、")
    );
  }
  match &s.source {
    RecipeSource::Image(img) => println!("来源：image {img}"),
    RecipeSource::Compose { container, .. } => {
      println!(
        "来源：compose{}",
        container
          .as_deref()
          .map(|c| format!("（主容器 {c}）"))
          .unwrap_or_default()
      );
    }
  }
  if !s.ports.is_empty() {
    let list: Vec<_> = s
      .ports
      .iter()
      .map(|p| match (p.container, p.host) {
        (Some(c), _) => format!("{}={c}", p.name),
        (None, Some(h)) => format!("{}=:{h}", p.name),
        (None, None) => p.name.clone(),
      })
      .collect();
    println!("端口：{}", list.join("、"));
  }
  if !s.volumes.is_empty() {
    let list: Vec<_> = s
      .volumes
      .iter()
      .map(|v| format!("{}:{}", v.name, v.target))
      .collect();
    println!("托管卷：{}", list.join("、"));
  }
  if !s.vars.is_empty() {
    println!("变量：");
    for v in &s.vars {
      let def = v
        .default
        .as_deref()
        .map(|d| format!("（默认 {d}）"))
        .unwrap_or_default();
      println!("  {}  {}{def}", v.key, v.description);
    }
  }
  if !s.secrets.is_empty() {
    println!("密钥槽位：");
    for sec in &s.secrets {
      let kind = if sec.file { "[FILE] " } else { "" };
      println!("  {}  {kind}{}", sec.key, sec.description);
    }
  }
  if !s.routes.is_empty() {
    println!("路由接入建议：{} 条", s.routes.len());
  }
  if !s.note.is_empty() {
    println!("备忘：\n{}", s.note);
  }
  if !view.warnings.is_empty() {
    println!("提示：");
    for w in &view.warnings {
      println!("  - {w}");
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeSet;
  use wharf_api_types::recipe::{
    RecipePort, RecipeRouteHint, RecipeSecretParam, RecipeVarParam,
    RecipeVolume,
  };

  #[test]
  fn recipe_toml_roundtrip_and_unknown_field_rejection() {
    let spec = RecipeSpec {
      format_version: RECIPE_FORMAT_VERSION,
      name: "demo-app".into(),
      title: "Demo App".into(),
      description: "测试配方".into(),
      tags: BTreeSet::from(["web".into()]),
      note: "部署后检查健康状态".into(),
      command: Some(vec!["serve".into()]),
      init_cmd: None,
      init_timeout_secs: None,
      start_timeout_secs: Some(60),
      stop_grace_secs: None,
      stop_signal: None,
      shm_size: None,
      cap_add: vec![],
      init: Some(true),
      group_add: vec![],
      hostname: None,
      timezone: Some("Asia/Shanghai".into()),
      pull_policy: None,
      user: None,
      self_refs: false,
      compose_env: false,
      source: RecipeSource::Image("nginx:1.27".into()),
      ports: vec![RecipePort {
        name: "http".into(),
        container: Some(80),
        host: None,
        udp: false,
      }],
      volumes: vec![RecipeVolume {
        name: "data".into(),
        target: "/data".into(),
        read_only: false,
        owner: None,
      }],
      files: vec![],
      env: BTreeMap::from([
        ("APP_URL".into(), "{{var:APP_URL}}".into()),
        ("API_KEY".into(), "{{secret:API_KEY}}".into()),
      ]),
      vars: vec![RecipeVarParam {
        key: "APP_URL".into(),
        required: true,
        default: None,
        description: "外部访问地址".into(),
      }],
      secrets: vec![RecipeSecretParam {
        key: "API_KEY".into(),
        required: true,
        file: false,
        description: "应用密钥".into(),
      }],
      routes: vec![RecipeRouteHint {
        port: Some("http".into()),
        block_scanners: true,
        ..Default::default()
      }],
      limits: None,
      container_limits: BTreeMap::new(),
      ulimits: BTreeMap::new(),
      tmpfs: BTreeMap::new(),
      log_max: None,
      monitor: None,
    };

    let toml_text = to_recipe_toml(&spec).unwrap();
    let parsed = parse_recipe_toml(&toml_text).unwrap();
    assert_eq!(parsed, spec);

    let bad_toml = format!("{toml_text}\ntypo_field = 123\n");
    assert!(parse_recipe_toml(&bad_toml).is_err());

    let app = crate::command_paths::app();
    assert!(
      crate::command_paths::parse(
        &app,
        &[
          "wharf",
          "recipe",
          "deploy",
          "demo-app",
          "--server",
          "s1",
          "--name",
          "app2",
          "--var",
          "APP_URL=https://a.test",
          "--secret",
          "API_KEY=MY_KEY",
          "--host",
          "a.test",
        ]
      )
      .is_ok()
    );
  }
}
