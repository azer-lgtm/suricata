// SPDX-FileCopyrightText: Copyright 2023 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

use crate::command::client::{Client, ClientError, Response, ServerIdentity};
use crate::command::commands::CommandParser;
use crate::command::commands::Commands;
use crate::command::rustyprompt::RustyPrompt;
use clap::Parser;
use serde_json::json;

#[cfg(unix)]
fn default_endpoint() -> String {
    option_env!("LOCALSTATEDIR")
        .map(|dir| format!("{dir}/suricata-command.socket"))
        .unwrap_or_else(|| "/var/run/suricata/suricata-command.socket".into())
}

#[cfg(windows)]
fn default_endpoint() -> String {
    r"\\.\pipe\suricata-command".into()
}

#[derive(Parser, Debug)]
struct Args {
    /// Enable verbose output
    #[arg(long, short)]
    verbose: bool,

    /// Execute command and return JSON
    #[arg(long, short)]
    command: Option<String>,

    /// Optional path to the Suricata command endpoint
    socket: Option<String>,

    /// Windows service expected to own the command pipe
    #[cfg(windows)]
    #[arg(long, default_value = "Suricata")]
    windows_service: String,

    /// Allow a foreground Windows command server in a debug build
    #[cfg(all(windows, feature = "windows-command-debug"))]
    #[arg(long)]
    windows_debug_access: bool,
}

impl Args {
    fn server_identity(&self) -> ServerIdentity {
        #[cfg(all(windows, feature = "windows-command-debug"))]
        if self.windows_debug_access {
            return ServerIdentity::Debug;
        }

        #[cfg(windows)]
        return ServerIdentity::Service(self.windows_service.clone());

        #[cfg(unix)]
        ()
    }
}

pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let identity = args.server_identity();
    let socket_filename = args.socket.unwrap_or_else(default_endpoint);

    let verbose = args.verbose;
    if verbose {
        println!("Using Suricata command endpoint: {}", socket_filename);
    }

    let client = match Client::connect(&socket_filename, verbose, identity) {
        Ok(client) => client,
        Err(err) => {
            eprintln!("Unable to connect to {}: {}", socket_filename, err);
            std::process::exit(1);
        }
    };

    if let Some(command) = args.command {
        run_batch_command(client, &command)
    } else {
        run_interactive(client)
    }
}

fn run_interactive(mut client: Client) -> Result<(), Box<dyn std::error::Error>> {
    client.send(&json!({"command": "command-list"}))?;
    let response = client.read()?;
    let server_commands: Vec<String> =
        serde_json::from_value(response["message"]["commands"].clone())?;
    println!("Command list: {}, quit", server_commands.join(", "));
    let commands = Commands::new(server_commands);
    let command_parser = CommandParser::new(&commands);
    let mut prompt = RustyPrompt::new(commands.clone());

    while let Some(line) = prompt.readline() {
        if line.starts_with("quit") {
            break;
        }
        let mut retry = false;
        loop {
            match command_parser.parse(&line) {
                Ok(command) => match interactive_request_response(&mut client, &command) {
                    Ok(response) => {
                        let response: Response = serde_json::from_value(response).unwrap();
                        if response.status == "OK" {
                            println!("Success:");
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&response.message).unwrap()
                            );
                        } else {
                            println!("Error:");
                            println!("{}", serde_json::to_string(&response.message).unwrap());
                        }
                        break;
                    }
                    Err(err) => {
                        println!("Error: {}", err);
                        if retry {
                            break;
                        }
                        if let Err(err) = client.reconnect() {
                            println!("Error: {}", err);
                            break;
                        } else {
                            retry = true;
                            continue;
                        }
                    }
                },
                Err(err) => {
                    println!("{}", err);
                    break;
                }
            }
        }
    }

    Ok(())
}

fn run_batch_command(mut client: Client, command: &str) -> Result<(), Box<dyn std::error::Error>> {
    client.send(&json!({"command": "command-list"}))?;
    let response = client.read()?;
    let server_commands: Vec<String> =
        serde_json::from_value(response["message"]["commands"].clone())?;
    let commands = Commands::new(server_commands);
    let command_parser = CommandParser::new(&commands);
    let command = command_parser.parse(command)?;
    client.send(&command)?;
    let response = client.read()?;
    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

fn interactive_request_response(
    client: &mut Client, msg: &serde_json::Value,
) -> Result<serde_json::Value, ClientError> {
    client.send(msg)?;
    let response = client.read()?;
    Ok(response)
}
