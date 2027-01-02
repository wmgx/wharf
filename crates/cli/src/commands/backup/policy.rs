use super::super::output::out;
use super::super::run::changes;
use crate::BackupCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use wharf_api_types::ApiError;
use wharf_api_types::backup::BackupPolicy;
use wharf_api_types::backup::validate_backup_excludes;
use wharf_api_types::spec::BackupSpec;
use wharf_api_types::spec::Change;
use wharf_api_types::view::ServiceView;

pub(super) async fn run_policy(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let get_service = |name: &str| {
    let url = format!("/api/services/{}", seg(name));
    async move { c.get::<ServiceView>(&url).await }
  };
  let change = |name, spec| Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name,
    spec,
    adopt: None,
  };
  match cmd {
    BackupCmd::Enable {
      service,
      to,
      exclude,
      retention,
      apply,
    } => {
      let mut spec = get_service(&service).await?.spec;
      let mut policy = spec.backup.take().unwrap_or(BackupSpec {
        to: to.clone(),
        exclude: vec![],
        retention: None,
      });
      policy.to = to;
      policy.exclude.extend(exclude);
      policy.exclude = validate_backup_excludes(&policy.exclude)?;
      policy.retention = retention.merge(policy.retention)?;
      spec.backup = Some(policy);
      changes(c, vec![change(service, spec)], apply, j).await
    }
    BackupCmd::Set {
      service,
      to,
      exclude,
      unset_exclude,
      clear_exclude,
      retention,
      apply,
    } => {
      let mut spec = get_service(&service).await?.spec;
      let edited = to.is_some()
        || !exclude.is_empty()
        || !unset_exclude.is_empty()
        || clear_exclude
        || retention.edited();
      if !edited {
        if apply.apply
          || apply.note.is_some()
          || !apply.confirm.is_empty()
          || apply.dns_verify.mode().is_some()
        {
          return Err(
            ApiError::invalid("没有指定要修改的备份配置项")
              .with_hint("不带 --apply 可只读查看当前配置")
              .into(),
          );
        }
        let policy = spec.backup.as_ref();
        let result = BackupPolicy {
          service,
          enabled: policy.is_some(),
          to: policy.map(|p| p.to.clone()),
          exclude: policy
            .map(|p| p.exclude.clone())
            .unwrap_or_default(),
          retention: policy.and_then(|p| p.retention),
          effective_retention: policy
            .and_then(|p| p.retention)
            .unwrap_or_default(),
        };
        out(j, &result, |value| {
          if let Some(to) = &value.to {
            println!("{}：备份到 {to}", value.service);
            print::backup_policy(
              value.effective_retention,
              &value.exclude,
            );
          } else {
            println!("{}：没有开启备份", value.service);
          }
        });
        return Ok(());
      }
      let mut policy = match (spec.backup.take(), to.as_ref()) {
        (Some(policy), _) => policy,
        (None, Some(to)) => BackupSpec {
          to: to.clone(),
          exclude: vec![],
          retention: None,
        },
        (None, None) => return Err(
          ApiError::invalid("服务尚未开启备份")
            .with_hint(format!(
              "开启请运行 wharf data backup enable {service} --to <server>"
            ))
            .into(),
        ),
      };
      if let Some(to) = to {
        policy.to = to;
      }
      let removed = validate_backup_excludes(&unset_exclude)?;
      policy
        .exclude
        .retain(|r| !clear_exclude && !removed.contains(r));
      policy.exclude.extend(exclude);
      policy.exclude = validate_backup_excludes(&policy.exclude)?;
      policy.retention = retention.merge(policy.retention)?;
      spec.backup = Some(policy);
      changes(c, vec![change(service, spec)], apply, j).await
    }
    BackupCmd::Disable { service, apply } => {
      let mut spec = get_service(&service).await?.spec;
      spec.backup = None;
      changes(c, vec![change(service, spec)], apply, j).await
    }
    _ => unreachable!(),
  }
}
