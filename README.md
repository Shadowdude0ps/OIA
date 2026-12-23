# Background check bot

Never put tokens or the database link in these files. They go in Render only.

## 1. Discord
1. https://discord.com/developers/applications -> New Application -> Bot -> Reset Token. Copy it.
2. OAuth2 -> URL Generator: scopes `bot` and `applications.commands`; permissions View Channels and Send Messages.
   Open the link and invite the bot.
3. Discord Settings -> Advanced -> Developer Mode on. Right-click your server -> Copy Server ID.

## 2. Database
Create a free project at https://neon.com and copy the connection string. Tables are created automatically.

## 3. GitHub
Create a PRIVATE repository and upload everything inside this folder (not the zip).
Check that `.gitignore` and `.python-version` are there; hidden files are easy to miss.

## 4. Render
New -> Web Service -> pick the repository -> Free.
- Build command: `pip install -r requirements.txt`
- Start command: `python bgc_bot.py`

Environment variables:

| Name | Value |
|---|---|
| DISCORD_TOKEN | bot token |
| GUILD_ID | server ID |
| AUDIT_KEY | long random text (40+ characters). Never change it, or /audit verify fails |
| DATABASE_URL | Neon connection string |

## 5. Keep it awake
Point your pinger (for example UptimeRobot) at the Render URL every 5 minutes.

## 6. First run
In Discord: `/setup roles`, then `/group set` to add your groups.
Make the log channel private and allow the bot to post in it.
