//! `river teams` — inspect active team details, members, and pending invitations (read-only).
//!
//! Security exclusions: all team membership, invitation, and lifecycle mutations are
//! intentionally omitted from the CLI and rejected by both `river api` and Console's
//! CLI session policy; manage team membership and invitations in River Console.

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::commands::AppContext;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_timestamp, new_table};

#[derive(Debug, Args)]
#[command(
    about = "Inspect active team details, members, and pending invitations (read-only)",
    after_help = "Examples:\n  river teams get\n  river teams members list\n  river teams members list --fresh --json\n  river teams invites list"
)]
pub struct TeamsArgs {
    #[command(subcommand)]
    pub command: TeamsCommand,
}

#[derive(Debug, Subcommand)]
pub enum TeamsCommand {
    /// Get details for the active team (or a specified team UUID)
    Get(TeamGetArgs),
    /// List members of the active team
    Members(TeamMembersArgs),
    /// List pending invitations for the active team
    Invites(TeamInvitesArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river teams get\n  river teams get <TEAM_UUID>\n  river teams get --fields id,name,role,cli_auth_enabled"
)]
pub struct TeamGetArgs {
    /// Team UUID (defaults to the active session/profile team or --team)
    pub id: Option<Uuid>,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect members of the active team (read-only)",
    after_help = "Examples:\n  river teams members list\n  river teams members list --fresh --json"
)]
pub struct TeamMembersArgs {
    #[command(subcommand)]
    pub command: TeamMembersCommand,
}

#[derive(Debug, Subcommand)]
pub enum TeamMembersCommand {
    /// List members of the active team (GET /api/teams/{id}/members)
    List(TeamMembersListArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river teams members list\n  river teams members list --fresh --jsonl --fields member_email,role"
)]
pub struct TeamMembersListArgs {
    /// Bypass cached member display metadata
    #[arg(long)]
    pub fresh: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect pending invitations for the active team (read-only)",
    after_help = "Examples:\n  river teams invites list\n  river teams invites list --json"
)]
pub struct TeamInvitesArgs {
    #[command(subcommand)]
    pub command: TeamInvitesCommand,
}

#[derive(Debug, Subcommand)]
pub enum TeamInvitesCommand {
    /// List pending invitations for the active team (GET /api/teams/{id}/invitations)
    #[command(
        after_help = "Examples:\n  river teams invites list\n  river teams invites list --json\n  river teams invites list --jsonl --fields id,invitee_email,role"
    )]
    List,
}

#[derive(Debug, Deserialize)]
struct TeamDetail {
    id: Uuid,
    name: String,
    created_by_email: String,
    created_at: DateTime<Utc>,
    role: String,
    #[serde(default)]
    cli_auth_enabled: bool,
    #[serde(default)]
    members: Vec<TeamMemberView>,
    #[serde(default)]
    pending_invitations: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct TeamMemberView {
    #[serde(alias = "member_email", alias = "email")]
    email: String,
    role: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct TeamInvitationView {
    id: String,
    invitee_email: String,
    role: String,
    invited_by_email: String,
    status: String,
    created_at: DateTime<Utc>,
}

pub async fn run(ctx: &AppContext, args: TeamsArgs) -> CliResult<()> {
    match args.command {
        TeamsCommand::Get(get_args) => run_get(ctx, get_args).await,
        TeamsCommand::Members(members_args) => match members_args.command {
            TeamMembersCommand::List(a) => run_members_list(ctx, a).await,
        },
        TeamsCommand::Invites(invites_args) => match invites_args.command {
            TeamInvitesCommand::List => run_invites_list(ctx).await,
        },
    }
}

async fn run_get(ctx: &AppContext, args: TeamGetArgs) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    let resolved_team = match args.id {
        Some(id) => Some(id),
        None => client.resolve_effective_team_id().await?,
    };
    let team_id = ctx.require_team_id(&auth, resolved_team)?;
    let path = format!("/api/teams/{team_id}");

    let raw: Value = client.get_json(&path).await?;
    let detail: TeamDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/teams/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("ID:                  {}", detail.id);
        println!(
            "Name:                {}",
            crate::output::sanitize_terminal_text(&detail.name)
        );
        println!(
            "Your Role:           {}",
            crate::output::sanitize_terminal_text(&detail.role)
        );
        println!("CLI Auth Enabled:    {}", detail.cli_auth_enabled);
        println!(
            "Created By:          {}",
            crate::output::sanitize_terminal_text(&detail.created_by_email)
        );
        println!("Created At:          {}", fmt_timestamp(detail.created_at));
        println!("Members:             {}", detail.members.len());
        println!("Pending Invitations: {}", detail.pending_invitations.len());
        if !detail.members.is_empty() {
            println!();
            let mut table = new_table(&["Member Email", "Role"]);
            for m in &detail.members {
                table.add_row(vec![m.email.clone(), m.role.clone()]);
            }
            println!("{table}");
        }
    })
}

async fn run_members_list(ctx: &AppContext, args: TeamMembersListArgs) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    let resolved_team = client.resolve_effective_team_id().await?;
    let team_id = ctx.require_team_id(&auth, resolved_team)?;
    let path = format!("/api/teams/{team_id}/members");
    let query = if args.fresh {
        vec![("fresh".to_string(), "true".to_string())]
    } else {
        Vec::new()
    };

    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let members: Vec<TeamMemberView> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/teams/{{id}}/members response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "members", || {
        if members.is_empty() {
            println!("No team members found.");
            return;
        }
        let mut table = new_table(&["Email", "Role", "Display Name", "Joined At"]);
        for m in &members {
            table.add_row(vec![
                m.email.clone(),
                m.role.clone(),
                fmt_opt_str(m.display_name.as_deref()).to_string(),
                m.created_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        println!("{table}");
    })
}

async fn run_invites_list(ctx: &AppContext) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    let resolved_team = client.resolve_effective_team_id().await?;
    let team_id = ctx.require_team_id(&auth, resolved_team)?;
    let path = format!("/api/teams/{team_id}/invitations");

    let raw: Value = client.get_json(&path).await?;
    let invites: Vec<TeamInvitationView> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/teams/{{id}}/invitations response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "invitations", || {
        if invites.is_empty() {
            println!("No pending invitations found.");
            return;
        }
        let mut table = new_table(&[
            "ID",
            "Invitee Email",
            "Role",
            "Status",
            "Invited By",
            "Created At",
        ]);
        for inv in &invites {
            table.add_row(vec![
                inv.id.clone(),
                inv.invitee_email.clone(),
                inv.role.clone(),
                inv.status.clone(),
                inv.invited_by_email.clone(),
                inv.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
    })
}
