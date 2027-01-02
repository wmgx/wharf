use super::super::output::out;
use super::super::output::pretty;
use super::super::run::changes;
use super::infer_ignore_image;
use crate::ServiceCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::Value;
use serde_json::json;
use wharf_api_types::ApiError;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::Source;
use wharf_api_types::spec::UpdateIgnoreScope;
use wharf_api_types::spec::UpdateIgnoreSpec;
use wharf_api_types::view::ServiceView;

pub(super) async fn set(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Set {
    name,
    display_name,
    unset_display_name,
    group,
    unset_group,
    hidden,
    no_hidden,
    primary_domain,
    unset_primary_domain,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let base = format!("/api/services/{}", seg(&name));
  if !(display_name.is_some()
    || unset_display_name
    || group.is_some()
    || unset_group
    || hidden
    || no_hidden
    || primary_domain.is_some()
    || unset_primary_domain)
  {
    apply.check_read_only()?;
    let view: ServiceView = c.get(&base).await?;
    let summary = json!({
      "service": view.name,
      "display_name": view.spec.display_name,
      "group": view.spec.group,
      "hidden": view.spec.hidden,
      "primary_domain": view.spec.primary_domain,
    });
    out(j, &summary, |_| {
      println!("服务：{}", view.name);
      println!(
        "展示名称：{}",
        view.spec.display_name.as_deref().unwrap_or("（未设置）")
      );
      println!(
        "分组：{}",
        view.spec.group.as_deref().unwrap_or("（未设置）")
      );
      println!(
        "隐藏：{}",
        if view.spec.hidden { "是" } else { "否" }
      );
      println!(
        "主域名：{}",
        view.spec.primary_domain.as_deref().unwrap_or("（未设置）")
      );
    });
    return Ok(());
  }
  let mut spec = c.get::<ServiceView>(&base).await?.spec;
  if unset_display_name {
    spec.display_name = None;
  } else if let Some(dn) = display_name {
    spec.display_name = Some(dn);
  }
  if unset_group {
    spec.group = None;
  } else if let Some(g) = group {
    spec.group = Some(g);
  }
  if hidden {
    spec.hidden = true;
  } else if no_hidden {
    spec.hidden = false;
  }
  if unset_primary_domain {
    spec.primary_domain = None;
  } else if let Some(domain) = primary_domain {
    spec.primary_domain = Some(domain);
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      name,
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn update_ignore(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::UpdateIgnore {
    name,
    image,
    all,
    major,
    clear,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  if !all && !major && !clear {
    apply.check_read_only()?;
    out(j, &spec.update_ignore, |rules| {
      for rule in rules {
        println!(
          "{}  {}",
          rule.image,
          match rule.scope {
            UpdateIgnoreScope::All => "全部",
            UpdateIgnoreScope::Major => "大版本",
          }
        );
      }
    });
    return Ok(());
  }
  if clear {
    spec
      .update_ignore
      .retain(|r| image.as_ref().is_some_and(|i| &r.image != i));
  } else {
    let image = match image {
      Some(image) => image,
      None => infer_ignore_image(&spec.source)?,
    };
    let scope = if all {
      UpdateIgnoreScope::All
    } else {
      UpdateIgnoreScope::Major
    };
    spec.update_ignore.retain(|rule| rule.image != image);
    spec.update_ignore.push(UpdateIgnoreSpec { image, scope });
    spec.update_ignore.sort();
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn monitor(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Monitor {
    name,
    start_timeout,
    path,
    port,
    expect,
    keyword,
    header,
    unset_header,
    clear_headers,
    interval,
    retries,
    off,
    on,
    unset_port,
    unset_expect,
    unset_keyword,
    unset_start_timeout,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let view = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?;
  let mut spec = view.spec;
  let edit_monitor = off
    || on
    || unset_port
    || unset_expect
    || unset_keyword
    || path.is_some()
    || port.is_some()
    || expect.is_some()
    || keyword.is_some()
    || !header.is_empty()
    || !unset_header.is_empty()
    || clear_headers
    || interval.is_some()
    || retries.is_some();
  if !edit_monitor && start_timeout.is_none() && !unset_start_timeout
  {
    apply.check_read_only()?;
    return crate::service_checks::show_monitor(
      &name,
      &spec,
      view.monitor.as_ref(),
      j,
    );
  }
  if unset_start_timeout || start_timeout.is_some() {
    spec.start_timeout_secs =
      start_timeout.filter(|seconds| *seconds != 0);
  }
  let enable = on
    || path.is_some()
    || port.as_ref().is_some_and(|p| !p.trim().is_empty())
    || expect.is_some_and(|code| code != 0)
    || keyword.as_ref().is_some_and(|k| !k.is_empty())
    || !header.is_empty()
    || interval.is_some_and(|secs| secs != 0)
    || retries.is_some();
  if edit_monitor && (off || enable || spec.monitor.is_some()) {
    if off {
      spec.monitor = None;
    } else {
      let m = spec.monitor.get_or_insert_with(Default::default);
      if let Some(path) = path {
        m.path = path;
      }
      if unset_port || port.is_some() {
        m.port = port.filter(|port| !port.trim().is_empty());
      }
      if unset_expect || expect.is_some() {
        m.expect = expect.filter(|expect| *expect != 0);
      }
      if unset_keyword || keyword.is_some() {
        m.keyword = keyword.filter(|keyword| !keyword.is_empty());
      }
      if let Some(secs) = interval {
        m.interval_secs = (secs != 0).then_some(secs);
      }
      if retries.is_some() {
        m.retries = retries;
      }
      if clear_headers {
        m.headers.clear();
      }
      for key in unset_header {
        m.headers.retain(|old, _| !old.eq_ignore_ascii_case(&key));
      }
      for item in header {
        let split = item.find([':', '=']).ok_or_else(|| {
          ApiError::invalid("请求头要写成 Key: Value 或 Key=Value")
        })?;
        let (key, value) =
          (item[..split].trim(), item[split + 1..].trim());
        m.headers.retain(|old, _| !old.eq_ignore_ascii_case(key));
        m.headers.insert(key.to_string(), value.to_string());
      }
    }
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn limits(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Limits {
    name,
    container,
    limits,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  let editing = off || limits.has_edits();
  if !editing {
    apply.check_read_only()?;
  }
  if !editing && container.is_none() {
    out(
      j,
      &crate::runtime_options::LimitView {
        service: &name,
        container: None,
        limits: spec.limits,
        effective: None,
      },
      pretty,
    );
    return Ok(());
  }
  if let Source::Compose { content, .. } = &spec.source {
    let components = wharf_api_types::compose::parse_compose(
      content.as_deref().unwrap_or_default(),
    )?;
    let component = crate::runtime_options::select_component(
      &components,
      container.as_deref(),
    )?;
    let legacy_target = spec.container.as_deref().map_or_else(
      || {
        components["services"]
          .as_mapping()
          .is_some_and(|services| services.len() == 1)
      },
      |target| target == component,
    );
    let declared =
      spec.container_limits.get(component).cloned().or_else(|| {
        legacy_target.then(|| spec.limits.clone()).flatten()
      });
    if !editing {
      let rows: Vec<wharf_api_types::resources::UsageRow> = c
        .get(&format!(
          "/api/metrics/top?service={}&containers=true",
          seg(&name)
        ))
        .await?;
      let effective = rows
        .iter()
        .flat_map(|row| &row.components)
        .find(|row| row.name == component)
        .map(|row| crate::runtime_options::EffectiveLimits {
          memory_bytes: row.memory_limit,
          cpu_milli: row.cpu_limit_milli,
          pids: row.pids_limit,
        });
      out(
        j,
        &crate::runtime_options::LimitView {
          service: &name,
          container: Some(component),
          limits: declared,
          effective,
        },
        pretty,
      );
      return Ok(());
    }
    let updated = if off { None } else { limits.apply(declared)? };
    if legacy_target {
      spec.limits = None;
    }
    if let Some(updated) = updated {
      spec.container_limits.insert(component.into(), updated);
    } else {
      spec.container_limits.remove(component);
    }
  } else {
    if container.is_some() {
      return Err(
        ApiError::invalid("--container 只用于 Compose 来源").into(),
      );
    }
    spec.limits = if off {
      None
    } else {
      limits.apply(spec.limits)?
    };
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

pub(super) async fn file(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::File {
    cmd: None,
    name,
    container,
    path,
    file,
    raw,
    rm,
    metadata,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let name = name.ok_or_else(|| {
    ApiError::invalid("请指定服务名")
      .suggest("wharf service file --help")
  })?;
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  let Some(path) = path else {
    apply.check_read_only()?;
    let list: Vec<Value> = spec
          .files
          .iter()
          .map(
            |f| json!({ "path": f.path, "bytes": f.content.len(), "init_only": f.init_only,
              "mode": f.mode, "owner": f.owner, "on_change": f.on_change.as_deref().unwrap_or("recreate") }),
          )
          .collect();
    out(j, &list, |l| {
      if l.is_empty() {
        println!("服务 {name} 没有配置文件");
      }
      for f in l {
        println!(
          "{}  {} 字节",
          f["path"].as_str().unwrap_or(""),
          f["bytes"]
        );
      }
    });
    return Ok(());
  };
  let missing = || -> CliError {
    ApiError::not_found(format!("服务 {name} 没有配置文件 {path}"))
      .suggest(format!("wharf service file {name}"))
      .into()
  };
  if rm {
    let before = spec.files.len();
    spec.files.retain(|f| f.path != path);
    if spec.files.len() == before {
      return Err(missing());
    }
  } else if file.is_some() || metadata.has_edits() {
    let previous = spec.files.iter().position(|f| f.path == path);
    let mut next = previous.map(|index| spec.files[index].clone());
    if let Some(src) = file {
      let content = (if src == "-" {
        std::io::read_to_string(std::io::stdin())
      } else {
        std::fs::read_to_string(&src)
      })
      .map_err(|e| {
        ApiError::invalid(format!("读不了文件 {src}：{e}"))
          .with_hint("只支持文本文件；从标准输入读用 --file -")
      })?;
      let next =
        next.get_or_insert(wharf_api_types::spec::FileSpec {
          path: path.clone(),
          content: String::new(),
          raw,
          file: None,
          init_only: false,
          mode: None,
          owner: None,
          on_change: None,
        });
      next.content = content;
      if raw {
        next.raw = true;
      }
    }
    let mut next = next.ok_or_else(missing)?;
    if metadata.init_only || metadata.no_init_only {
      next.init_only = metadata.init_only;
    }
    if metadata.mode.is_some() || metadata.unset_mode {
      next.mode = metadata.mode;
    }
    if metadata.owner.is_some() || metadata.unset_owner {
      next.owner = metadata.owner;
    }
    if metadata.on_change.is_some() || metadata.unset_on_change {
      next.on_change = metadata.on_change;
    }
    match previous {
      Some(index) => spec.files[index] = next,
      None => spec.files.push(next),
    }
  } else {
    apply.check_read_only()?;
    let f = spec
      .files
      .iter()
      .find(|f| f.path == path)
      .ok_or_else(missing)?;
    out(j, f, |f| print!("{}", f.content));
    return Ok(());
  }
  if let Some(container) = container {
    spec.container = Some(container);
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}
