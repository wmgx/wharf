//! 只收集本轮已经通过静默、确认、抑制和汇总判断的即时通知。

use super::{
  AlertMeta, AppState, BTreeMap, Delivery, Event, Override, World,
  ev, observe_sample, record_at_with_meta, send_urgent,
  set_firing_delivery,
};

struct Item {
  host: String,
  event: Event,
  meta: Option<AlertMeta>,
  cause: String,
}

pub(crate) struct DomainBatch<'a> {
  pub(super) world: &'a World,
  now: i64,
  cause: String,
  groups: BTreeMap<(String, bool, Vec<String>), Vec<Item>>,
}

impl<'a> DomainBatch<'a> {
  pub(crate) fn new(world: &'a World, now: i64) -> Self {
    Self {
      world,
      now,
      cause: String::new(),
      groups: BTreeMap::new(),
    }
  }

  pub(crate) async fn observe(
    &mut self,
    state: &AppState,
    host: &str,
    ok: bool,
    detail: &str,
    cause: &str,
  ) {
    self.cause = cause.to_owned();
    observe_sample(
      state,
      self.now,
      "probe.ok",
      host,
      f64::from(u8::from(ok)),
      detail,
      Some(self),
    )
    .await;
  }

  pub(super) fn add(
    &mut self,
    group: String,
    host: &str,
    ok: bool,
    o: &Override,
    event: Event,
    meta: Option<AlertMeta>,
  ) {
    self
      .groups
      .entry((group, ok, o.targets.clone()))
      .or_default()
      .push(Item {
        host: host.to_owned(),
        event,
        meta,
        cause: std::mem::take(&mut self.cause),
      });
  }

  pub(crate) async fn flush(self, state: &AppState) {
    for ((group, ok, targets), items) in self.groups {
      let combined = combine(&group, ok, &items);
      for item in items {
        if let Some(summary) = &combined {
          if !ok {
            set_firing_delivery(
              state,
              ("domain_down".into(), item.host.clone()),
              Delivery::Urgent,
            )
            .await;
          }
          record_at_with_meta(
            state,
            self.now,
            "domain_down",
            Some(&item.host),
            &item.event,
            item.meta.as_ref(),
            ok,
            Some(format!("并入合并通知：{}", summary.title)),
          )
          .await;
        } else {
          send_urgent(
            state,
            "domain_down",
            Some(&item.host),
            &targets,
            ok,
            item.event,
            item.meta,
            self.now,
          )
          .await;
        }
      }
      if let Some(summary) = combined {
        send_urgent(
          state,
          "domain_down",
          None,
          &targets,
          ok,
          summary,
          Some(AlertMeta {
            gateway: Some(group),
            ..Default::default()
          }),
          self.now,
        )
        .await;
      }
    }
  }
}

fn combine(group: &str, ok: bool, items: &[Item]) -> Option<Event> {
  let n = items.len();
  if n < 3 {
    return None;
  }
  let status = if ok { "恢复了" } else { "打不开" };
  let mut body = items
    .iter()
    .take(10)
    .map(|item| item.host.as_str())
    .collect::<Vec<_>>()
    .join("、");
  if n > 10 {
    body.push_str(&format!("，另有 {} 个域名", n - 10));
  }
  let cause = &items[0].cause;
  if items.iter().all(|item| item.cause == *cause) {
    body.push_str(&format!("\n检查结果：{cause}"));
  } else if ok {
    body.push_str("\n这些域名已可访问");
  } else {
    body.push_str(&format!(
      "\n同一入口的 HTTP 检查失败，首个错误：{cause}"
    ));
  }
  Some(ev(format!("入口 {group} 下 {n} 个域名{status}"), body))
}
