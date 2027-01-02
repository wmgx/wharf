use clap::Parser;

use super::login_credentials;
use crate::{Cli, Command};

#[tokio::test]
async fn login_token_file_saves_only_the_credential_source() {
  let dir = tempfile::tempdir().unwrap();
  let file = dir.path().join("t.tok");
  let saved = dir.path().join("config.toml");
  let fixture = format!("fixture-{}", std::process::id());
  std::fs::write(&file, &fixture).unwrap();
  let key = "11".repeat(32);
  let args = [
    "wharf",
    "login",
    "--url",
    "https://core.example.test",
    "--core-key",
    &key,
    "--token-file",
    file.to_str().unwrap(),
  ];
  let cli = Cli::try_parse_from(args).unwrap();
  let Command::Login {
    url,
    core_key,
    token_file,
    token_cmd,
    ..
  } = cli.command
  else {
    panic!("应解析为 login");
  };
  let (config, token) = login_credentials(
    &url,
    core_key.as_deref().unwrap(),
    token_file,
    token_cmd,
  )
  .await
  .unwrap();
  assert!(token == fixture);
  config.save_to(&saved).unwrap();
  let text = std::fs::read_to_string(saved).unwrap();
  assert!(text.contains("token_file = "));
  assert!(!text.contains("token = "));
  assert!(!text.contains(&fixture));
  assert!(
    Cli::try_parse_from(
      args.into_iter().chain(["--token-cmd", "false"])
    )
    .is_err()
  );
}
