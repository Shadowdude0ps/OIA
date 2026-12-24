"""Roblox background check bot.  pip install -r requirements.txt
Environment variables: DISCORD_TOKEN, GUILD_ID, AUDIT_KEY (long random text),
DATABASE_URL (Postgres connection string)."""
import asyncio, gzip, hashlib, hmac, io, json, os, re, secrets, time
from datetime import datetime, timezone

from urllib.parse import quote

import aiohttp, discord, psycopg
from aiohttp import web
from psycopg.rows import dict_row
from matplotlib.figure import Figure
from discord import app_commands
from discord.ext import tasks

GUILD = discord.Object(id=int(os.environ["GUILD_ID"]))
KEY = os.environ["AUDIT_KEY"].encode()
LEVELS = ["CONFIDENTIAL", "SECRET", "TOP SECRET", "TS/SCI"]
COMPARTMENTS = "SAP CT CI LE COMINT NS JOINT HCS SAR FGI SIGMA SMU".split()
REQUIREMENT = "📋 **Requirement:** inventory must be PUBLIC (Roblox Settings → Privacy) for checks and clearances."

def connect():
    return psycopg.connect(os.environ["DATABASE_URL"], autocommit=True, row_factory=dict_row,
                           prepare_threshold=None, connect_timeout=15)

db = connect()

def run(sql, *args):
    global db
    for attempt in (1, 2):
        try:
            cur = db.execute(sql.replace("?", "%s"), args)
            return cur.fetchall() if cur.description else []
        except psycopg.OperationalError:  # free databases drop idle connections
            if attempt == 2:
                raise
            db = connect()

for table in (
    "config(k TEXT PRIMARY KEY, v BIGINT)",
    "users_flag(id BIGINT PRIMARY KEY, reason TEXT)",
    "groups_list(id BIGINT PRIMARY KEY, kind TEXT, reason TEXT)",
    "clearance(id BIGINT PRIMARY KEY, name TEXT, level TEXT, tags TEXT, expires BIGINT,"
    " status TEXT, by_id BIGINT, warned INT DEFAULT 0)",
    "audit(n BIGINT PRIMARY KEY, ts BIGINT, actor BIGINT, action TEXT, hash TEXT)"):
    run("CREATE TABLE IF NOT EXISTS " + table)
run("CREATE TABLE IF NOT EXISTS notes(id BIGINT, ts BIGINT, by_id BIGINT, note TEXT)")
run("ALTER TABLE users_flag ADD COLUMN IF NOT EXISTS name TEXT")
run("CREATE TABLE IF NOT EXISTS links(discord_id BIGINT PRIMARY KEY, roblox_id BIGINT UNIQUE, name TEXT)")
run("CREATE TABLE IF NOT EXISTS pending(discord_id BIGINT PRIMARY KEY, roblox_id BIGINT, name TEXT, code TEXT, expires BIGINT)")

run("CREATE TABLE IF NOT EXISTS temp_tags(id BIGINT, tag TEXT, expires BIGINT, PRIMARY KEY(id, tag))")
run("CREATE TABLE IF NOT EXISTS ranks(id BIGINT, group_id BIGINT, rank TEXT, PRIMARY KEY(id, group_id))")

run("CREATE TABLE IF NOT EXISTS requests(id BIGINT PRIMARY KEY, discord_id BIGINT, level TEXT, reason TEXT, ts BIGINT)")

def cfg(key):
    r = run("SELECT v FROM config WHERE k=?", key)
    return r[0]["v"] if r else None

def sign(prev, ts, actor, action):
    return hmac.new(KEY, f"{prev}|{ts}|{actor}|{action}".encode(), hashlib.sha256).hexdigest()

async def audit(i, action):
    await record(i.user.id, action)

STYLES = (  # start of the stored action, icon, title, colour
    ("DENIED", "⛔", "Access denied", 0xED4245), ("🚨 AUTO-SUSPENDED", "🚨", "Auto-suspended", 0xED4245),
    ("⌛ EXPIRED", "⌛", "Clearance expired", 0x99AAB5), ("⏰", "⏰", "Expiring soon", 0xFEE75C),
    ("clearance issue", "✅", "Clearance issued", 0x57F287), ("clearance renew REFUSED", "⛔", "Renewal refused", 0xED4245),
    ("clearance renew", "🔁", "Clearance renewed", 0x57F287), ("clearance reinstate REFUSED", "⛔", "Reinstate refused", 0xED4245),
    ("clearance reinstate", "♻️", "Clearance reinstated", 0x57F287), ("clearance suspend", "⏸️", "Clearance suspended", 0xE67E22),
    ("clearance revoke", "❌", "Clearance revoked", 0xED4245), ("clearance REFUSED", "⛔", "Clearance refused", 0xED4245),
    ("clearance grant", "🧩", "Temporary compartment", 0x5865F2), ("clearance check", "🔎", "Clearance check", 0x5865F2),
    ("clearance roster", "📋", "Roster check", 0x5865F2), ("bgc", "🕵️", "Background check", 0x5865F2),
    ("watchlist add", "🚩", "Watchlist added", 0xE67E22), ("watchlist remove", "🏳️", "Watchlist removed", 0x57F287),
    ("group", "👥", "Groups", 0x99AAB5), ("note", "📝", "Staff note", 0x99AAB5), ("link", "🔗", "Account linked", 0x5865F2),
    ("unlink", "✂️", "Account unlinked", 0x99AAB5),
    ("clearance request", "📨", "Clearance requested", 0x5865F2), ("request deny", "🚫", "Request denied", 0xED4245),
    ("rank change", "🎖️", "Rank change", 0xFEE75C))

def pretty(action):
    for start, icon, title, colour in STYLES:
        if action == start or action.startswith(start + " "):
            detail = action[len(start):].strip()
            if start in ("unlink",) and detail.isdigit():
                detail = f"<@{detail}>"
            return icon, title, detail, colour
    return "•", "Activity", action, 0x99AAB5

def entry(r):
    icon, title, detail, _ = pretty(r["action"])
    return f"{icon} **{title}** {detail[:350]}\n└ <t:{r['ts']}:R> by <@{r['actor']}> · #{r['n']}"

async def record(actor, action):
    last = run("SELECT n,hash FROM audit ORDER BY n DESC LIMIT 1")
    ts, prev = int(time.time()), last[0]["hash"] if last else ""
    h = sign(prev, ts, actor, action)
    n = last[0]["n"] + 1 if last else 1
    run("INSERT INTO audit VALUES(?,?,?,?,?)", n, ts, actor, action, h)
    channel = bot.get_channel(cfg("log") or 0)
    if channel:
        icon, title, detail, colour = pretty(action)
        embed = discord.Embed(title=f"{icon} {title}", description=detail[:2000] or None, color=colour,
                              timestamp=datetime.fromtimestamp(ts, timezone.utc))
        embed.add_field(name="By", value=f"<@{actor}>")
        embed.set_footer(text=f"#{n} · {h[:16]}")
        none = discord.AllowedMentions.none()
        try:
            await channel.send(embed=embed, allowed_mentions=none)
        except discord.HTTPException:
            try:  # no Embed Links permission
                await channel.send(f"{icon} **{title}** {detail[:1500]} by <@{actor}> `#{n} {h[:16]}`", allowed_mentions=none)
            except discord.HTTPException:
                pass

async def allowed(i, need):
    """1=Analyst 2=Leadership 3=Director. Server admins count as Director."""
    have = 3 if i.user.guild_permissions.administrator else 0
    ids = {r.id for r in i.user.roles}
    for n, key in enumerate(("analyst", "leadership", "director"), 1):
        if cfg(key) in ids:
            have = max(have, n)
    if have < need:
        await audit(i, f"DENIED /{i.command.qualified_name}")
        await i.response.send_message("⛔ You are not authorised.", ephemeral=True)
        return False
    await i.response.defer(ephemeral=True)
    return True

def is_director(i):
    return i.user.guild_permissions.administrator or cfg("director") in {r.id for r in i.user.roles}

# ---------- Roblox ----------
async def api(url, body=None, optional=False, errors=None):
    status, detail = "no response", ""
    key = os.environ.get("ROBLOX_API_KEY")
    headers = {"x-api-key": key} if key and url.startswith(
        ("https://friends.roblox.com/", "https://badges.roblox.com/", "https://apis.roblox.com/")) else {}
    for attempt in range(3):
        async with bot.http_session.request("POST" if body else "GET", url, json=body, headers=headers) as r:
            status = r.status
            if r.status == 429:
                await asyncio.sleep(2 ** attempt * 2)
                print("Roblox 429 (rate limited):", url, flush=True)
                continue
            if r.status >= 500 and attempt < 2:  # Roblox is briefly unavailable
                await asyncio.sleep(2 ** attempt * 2)
                continue
            if r.status == 200:
                return await r.json()
            detail = " ".join((await r.text()).split())[:150]
            print(f"Roblox {r.status}: {url} {detail}", flush=True)
            break
    if optional:
        if errors is not None:
            errors.append(f"{url.split('?')[0][8:]} (code {status}) {detail}")
        return None  # unknown, never treated as zero
    raise RuntimeError(f"Roblox lookup failed (code {status} from {url.split('?')[0][8:]}). No result was produced.")

async def find(username):
    d = await api("https://users.roblox.com/v1/usernames/users",
                  {"usernames": [username], "excludeBannedUsers": False})
    if not d["data"]:
        raise RuntimeError("No Roblox user with that name.")
    return d["data"][0]["id"], d["data"][0]["name"]

async def get_friends(uid, errors):
    ids, cursor = set(), ""
    for _ in range(25):  # 50 per page
        d = await api(f"https://friends.roblox.com/v1/users/{uid}/friends/find?limit=50&cursor={quote(cursor)}",
                      optional=True, errors=errors)
        if d is None:
            return None
        ids.update(f["id"] for f in d["PageItems"] if f["id"] > 0)
        cursor = d.get("NextCursor")
        if not cursor:
            return ids
    errors.append("friend list too long to read fully")
    return None

async def federal_groups(errors):
    """Roblox allies of the main group(s). The main groups themselves do not count."""
    ids, mains, complete = set(), set(), True
    for row in run("SELECT id FROM groups_list WHERE kind='federal'"):
        mains.add(row["id"])
        start = 0
        for _ in range(20):
            d = await api(f"https://groups.roblox.com/v1/groups/{row['id']}/relationships/allies"
                          f"?startRowIndex={start}&maxRows=100", optional=True, errors=errors)
            if d is None:
                complete = False
                break
            ids.update(g["id"] for g in d["relatedGroups"])
            nxt = d.get("nextRowIndex", 0)
            if not d["relatedGroups"] or nxt <= start or nxt >= d.get("totalGroupCount", 0):
                break
            start = nxt
    return ids - mains, complete

async def profile(uid):
    errors = []
    info, groups, friends, inv, badges, history = await asyncio.gather(
        api(f"https://users.roblox.com/v1/users/{uid}"),
        api(f"https://groups.roblox.com/v2/users/{uid}/groups/roles"),
        get_friends(uid, errors),
        api(f"https://apis.roblox.com/cloud/v2/users/{uid}/inventory-items?maxPageSize=10",
            optional=True, errors=errors),
        api(badge_url(uid), optional=True),
        api(f"https://users.roblox.com/v1/users/{uid}/username-history?limit=50", optional=True))
    federal, federal_ok = await federal_groups(errors)
    created = datetime.fromisoformat(info["created"][:19]).replace(tzinfo=timezone.utc)
    return dict(
        age=(datetime.now(timezone.utc) - created).days, banned=info["isBanned"],
        groups=groups["data"], friends=friends or set(), friends_known=friends is not None, errors=errors, federal=federal, federal_ok=federal_ok,
        inv=None if inv is None else True,  # a refusal could be privacy or the key
        badges=None if badges is None else len(badges.get("inventoryItems", [])),
        names=None if history is None else len(history["data"]))

# ---------- Badges ----------
def badge_url(uid, token=""):
    return (f"https://apis.roblox.com/cloud/v2/users/{uid}/inventory-items"
            f"?filter=badges%3Dtrue&maxPageSize=100&pageToken={quote(token, safe='')}")

async def badge_history(uid, errors):
    """Returns (badge count, award dates, capped). Reads at most 2000."""
    count, dates, token = 0, [], ""
    for _ in range(20):
        d = await api(badge_url(uid, token), optional=True, errors=errors)
        if d is None:
            return None, [], False
        items = d.get("inventoryItems", [])
        count += len(items)
        dates += [datetime.fromisoformat(x["addTime"][:19]) for x in items if x.get("addTime")]
        token = d.get("nextPageToken")
        if not token or not items:
            return count, sorted(dates), False
    return count, sorted(dates), True

def badge_chart(name, dates, capped):
    fig = Figure(figsize=(8, 4), layout="constrained")
    ax = fig.subplots()
    ax.step(dates, range(1, len(dates) + 1), where="post")
    ax.set_title(f"{name}: badges over time" + (" (first 2000 read)" if capped else ""))
    ax.set_ylabel("Badges")
    ax.set_xlim(right=datetime.now(timezone.utc).replace(tzinfo=None))  # end at today
    ax.grid(alpha=0.3)
    fig.autofmt_xdate()
    out = io.BytesIO()
    fig.savefig(out, format="png", dpi=120)
    out.seek(0)
    return out

# ---------- Scoring ----------
def link(gid, name):
    name = name.replace("[", "(").replace("]", ")")  # square brackets break Discord links
    return f"[{name}](https://www.roblox.com/communities/{gid})"

AGENCY_NAME = re.compile(r"(?<![A-Za-z0-9])(A\.?G\.?S|TUS)(?![A-Za-z0-9])", re.I)

def assess(uid, p):
    why, alts, lines, blockers = [], [], [], []
    def add(points, text, bucket=why):
        bucket.append((points, text))

    direct = run("SELECT reason FROM users_flag WHERE id=?", uid)
    if direct:
        add(60, f"Directly watchlisted: {direct[0]['reason']}")
        blockers.append("watchlisted")
    listed = {r["id"]: r for r in run("SELECT * FROM groups_list")}
    flagged_points = watched_points = 0
    for g in p["groups"]:
        gid, gname, rank = g["group"]["id"], g["group"]["name"], g["role"]["name"]
        row = listed.get(gid)
        federal = ((gid in p.get("federal", ()) or bool(AGENCY_NAME.search(gname)))
                   and not (row and row["kind"] in ("exclude", "federal")))  # "federal" marks the main group
        if federal and (not row or row["kind"] in ("cleared", "federal")) and not any(
                w in rank.lower() for w in ("suspend", "blacklist", "banned", "terminat",
                                            "citizen", "civilian", "visitor", "tourist")):
            p["employed"] = True
        if not row or row["kind"] in ("exclude", "federal"):
            lines.append(f"{'🦅' if federal else '▫️'} **{rank}** of {'federal agency ' if federal else ''}{link(gid, gname)} ({gid})")
            continue
        if row["kind"] == "flag":
            pts = min(20, 50 - flagged_points)
            flagged_points += pts
            add(pts, f"{rank} in flagged group {link(gid, gname)}: {row['reason']}")
            blockers.append(f"flagged group {gname}")
            lines.append(f"🚩 **{rank}** of flagged group {link(gid, gname)} ({gid})")
        elif row["kind"] == "watch":
            pts = min(10, 20 - watched_points)
            watched_points += pts
            add(pts, f"{rank} in watchlisted group {link(gid, gname)}: {row['reason']}")
            lines.append(f"👁️ **{rank}** of watchlisted group {link(gid, gname)} ({gid})")
        else:
            bad = any(w in rank.lower() for w in ("suspend", "blacklist", "banned", "terminat"))
            lines.append(f"{'⚠️' if bad else '🦅' if federal else '✅'} **{rank}** of {'federal agency' if federal else 'cleared group'} {link(gid, gname)} ({gid})")
            if bad:
                add(10, f"Disciplinary rank '{rank}' in {gname}")

    bad_friends = [r for r in run("SELECT * FROM users_flag") if r["id"] in p["friends"]]
    for k, r in enumerate(bad_friends[:10]):
        add(5 if k < 3 else 0, f"FRIEND ON WATCHLIST: [{r['name'] or r['id']}]"
            f"(https://www.roblox.com/users/{r['id']}/profile): {r['reason']}")
    if len(bad_friends) > 10:
        add(0, f"FRIEND ON WATCHLIST: {len(bad_friends) - 10} more not shown")
    if not p.get("friends_known", True):
        add(0, "Friend list could NOT be checked")
    if p["inv"] is None:
        add(0, "Inventory could NOT be checked")
    for e in p.get("errors", []):
        add(0, f"Failed request: {e}")
    if p["banned"]:
        add(20, "Account is banned by Roblox")
        blockers.append("banned account")
    if p["inv"] is False:
        add(15, "Inventory is private (requirement not met)")
        blockers.append("private inventory")
    elif p["inv"] is None:
        blockers.append("inventory could not be checked")

    if p["age"] < 180:
        add(20 if p["age"] < 30 else 10, f"Account is only {p['age']} days old", alts)
    if p.get("friends_known", True) and len(p["friends"]) < 10:
        add(8, f"Only {len(p['friends'])} friends", alts)
    if p["badges"] is not None and p["badges"] < 10:
        add(8, f"Only {p['badges']} badges", alts)
    if p["names"] is not None and p["names"] >= 3:
        add(5, f"{p['names']} past usernames", alts)

    score = min(100, sum(x for x, _ in why + alts))
    level = ["MINIMAL", "LOW", "GUARDED", "ELEVATED", "HIGH", "EXTREME"][
        sum(score >= t for t in (10, 25, 40, 60, 80))]
    return score, level, why, alts, lines, blockers

def suspend_if_needed(uid, blockers):
    hard = [b for b in blockers if b != "inventory could not be checked"]
    if hard:
        return bool(run("UPDATE clearance SET status='SUSPENDED' WHERE id=? AND status='ACTIVE' RETURNING id", uid))
    return False

def temp_tags(uid):
    return run("SELECT tag, expires FROM temp_tags WHERE id=? AND expires>? ORDER BY tag", uid, int(time.time()))

def clearance_text(uid):
    r = run("SELECT * FROM clearance WHERE id=?", uid)
    if not r:
        return "No clearance on record."
    c = r[0]
    status = "EXPIRED" if c["expires"] and c["expires"] < time.time() and c["status"] == "ACTIVE" else c["status"]
    expiry = f"<t:{c['expires']}:D>" if c["expires"] else "Never"
    temp = "".join(f"\nTemporary: {t['tag']} until <t:{t['expires']}:f>" for t in temp_tags(uid))
    return f"**{c['level']}** {c['tags']}{temp}\nStatus: {status} | Expires: {expiry} | By <@{c['by_id']}>"

# ---------- Discord roles ----------
async def sync_member(discord_id, uid):
    """Gives the role for a valid clearance and removes the others. False if Discord refused."""
    staff = {cfg(k) for k in ("analyst", "leadership", "director")}
    roles = {level: cfg(f"role_{n}") for n, level in enumerate(LEVELS)}
    managed = {r for r in roles.values() if r} - staff  # never hand out bot permissions
    guild = bot.get_guild(GUILD.id)
    if not managed:
        return True
    if not guild:
        return False
    want = None
    if not clearance_problems(uid):
        want = roles[run("SELECT level FROM clearance WHERE id=?", uid)[0]["level"]]
    try:
        member = await guild.fetch_member(discord_id)
        have = {r.id for r in member.roles}
        remove = [discord.Object(id=r) for r in managed & have if r != want]
        if remove:
            await member.remove_roles(*remove, reason="clearance sync")
        if want in managed and want not in have:
            await member.add_roles(discord.Object(id=want), reason="clearance sync")
    except discord.NotFound as e:
        return e.code == 10007  # 10007 = they left the server
    except discord.HTTPException as e:
        print("role sync", discord_id, repr(e), flush=True)
        return False
    return True

async def sync_roles(uid, i=None):
    for r in run("SELECT discord_id FROM links WHERE roblox_id=?", uid):
        if not await sync_member(r["discord_id"], uid) and i:
            await i.followup.send("⚠️ Discord roles could not be updated. Check the bot has Manage Roles "
                                  "and sits above the clearance roles.", ephemeral=True)

async def dm(discord_id, text):
    try:
        await (await bot.fetch_user(discord_id)).send(text, allowed_mentions=discord.AllowedMentions.none())
        return True
    except discord.HTTPException as e:
        print("dm", discord_id, repr(e), flush=True)
        return False

def is_self(i, uid):
    return bool(run("SELECT 1 FROM links WHERE discord_id=? AND roblox_id=?", i.user.id, uid))

async def dm_suspended(uid, reason=None):
    """DMs the linked member. Automatic suspensions give no reason, so watchlist details stay private."""
    c = run("SELECT level, tags FROM clearance WHERE id=?", uid)[0]
    ranks = [r["rank"] for r in run("SELECT rank FROM ranks WHERE id=?", uid) if r["rank"]]
    text = (f"⏸️ **Your clearance has been suspended.**\nLevel: {c['level']} {c['tags']}\n"
            + (f"Rank: {', '.join(ranks)}\n" if ranks else "")
            + (f"Reason: {reason}\n" if reason else "") + "Contact leadership if you have questions.")
    sent = False
    for r in run("SELECT discord_id FROM links WHERE roblox_id=?", uid):
        try:
            user = await bot.fetch_user(r["discord_id"])
            await user.send(text, allowed_mentions=discord.AllowedMentions.none())
            sent = True
        except discord.HTTPException as e:
            print("dm", r["discord_id"], repr(e), flush=True)
    return sent

async def alert(text):
    channel, role = bot.get_channel(cfg("log") or 0), cfg("leadership")
    if channel:
        try:
            await channel.send((f"<@&{role}> " if role else "") + text[:1800], allowed_mentions=discord.AllowedMentions(
                everyone=False, users=False, roles=[discord.Object(id=role)] if role else False))
        except discord.HTTPException as e:
            print("alert", repr(e), flush=True)

# ---------- Pages ----------
class Pages(discord.ui.View):
    def __init__(self, owner, title, lines, color):
        super().__init__(timeout=600)
        chunks = [""]
        for line in lines:
            line = line[:500]
            if len(chunks[-1]) + len(line) > 1500:
                chunks.append("")
            chunks[-1] += line + "\n"
        self.owner, self.n = owner, 0
        self.embeds = [discord.Embed(title=f"{title} ({k}/{len(chunks)})", description=c, color=color)
                       for k, c in enumerate(chunks, 1)]

    async def interaction_check(self, i):
        return i.user.id == self.owner

    async def turn(self, i, step):
        self.n = (self.n + step) % len(self.embeds)
        await i.response.edit_message(embed=self.embeds[self.n])

    @discord.ui.button(label="⬅️")
    async def prev(self, i, _): await self.turn(i, -1)
    @discord.ui.button(label="➡️")
    async def nxt(self, i, _): await self.turn(i, 1)
    @discord.ui.button(label="Exit", style=discord.ButtonStyle.danger)
    async def close(self, i, _):
        await i.response.edit_message(content="Closed.", embed=None, view=None)

async def show(i, title, lines, color=0x5865F2):
    view = Pages(i.user.id, title, lines, color)
    await i.followup.send(embed=view.embeds[0], view=view, ephemeral=True)

# ---------- Commands ----------
class Bot(discord.Client):
    def __init__(self):
        super().__init__(intents=discord.Intents.default())
        self.tree = app_commands.CommandTree(self)
    async def setup_hook(self):
        self.http_session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20))
        await self.tree.sync(guild=GUILD)
        await start_web()
        autoscan.start()

bot = Bot()

def command(name, description, parent=None):
    def wrap(fn):
        if parent:
            return parent.command(name=name, description=description)(fn)
        return bot.tree.command(name=name, description=description, guild=GUILD)(fn)
    return wrap

def group(name):
    g = app_commands.Group(name=name, description=f"{name} commands")
    bot.tree.add_command(g, guild=GUILD)
    return g

setup, watch, groups, clear, log = map(group, ("setup", "watchlist", "group", "clearance", "audit"))

@command("roles", "Set staff roles and log channel", setup)
async def setup_roles(i: discord.Interaction, analyst: discord.Role, leadership: discord.Role,
                      director: discord.Role, log_channel: discord.TextChannel):
    if not i.user.guild_permissions.administrator:
        return await i.response.send_message("⛔ Admins only.", ephemeral=True)
    for k, v in (("analyst", analyst), ("leadership", leadership), ("director", director), ("log", log_channel)):
        run("INSERT INTO config VALUES(?,?) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v", k, v.id)
    await i.response.send_message("✅ Setup saved.", ephemeral=True)
    await audit(i, "changed setup")

@command("bgc", "Background check with score breakdown")
async def bgc(i: discord.Interaction, username: str):
    if not await allowed(i, 1): return
    uid, name = await find(username)
    p = await profile(uid)
    score, level, why, alts, lines, blockers = assess(uid, p)
    suspended = suspend_if_needed(uid, blockers)
    await sync_roles(uid, i)
    if suspended:
        await dm_suspended(uid)
    errors = []
    count, dates, capped = await badge_history(uid, errors)
    await audit(i, f"bgc {name} ({uid}) score={score}" + (" clearance SUSPENDED" if suspended else ""))
    bar = "█" * (score // 10) + "░" * (10 - score // 10)
    status = ("🦅 **EMPLOYED BY THE FEDERAL GOVERNMENT**" if p.get("employed") else
              "Federal employment: none found" if p["federal_ok"] else "⚠️ Federal employment could NOT be fully checked")
    out = [REQUIREMENT, f"**{level}** `{bar}` {score}/100", status, "", "**Why this score**"]
    out += [f"🚩 +{p} {t}" for p, t in why] or ["✅ No flag or requirement issues."]
    out += ["", "**Possible alt signals** (manual review, not proof)"]
    out += [f"🔎 +{p} {t}" for p, t in alts] or ["None found."]
    out += ["", "**Badges**",
            "⚠️ Could NOT be checked" if count is None else f"{count}{'+' if capped else ''} badges"]
    out += [f"⚠️ Failed request: {e}" for e in dict.fromkeys(errors)]
    if count and len(dates) < count:
        out.append(f"⚠️ Graph dates incomplete: {len(dates)} of {count}")
    out += ["", "**Clearance**", clearance_text(uid), "", "**Groups**"] + (sorted(lines, key=lambda x: x.startswith("▫️")) or ["No groups."])
    await show(i, f"Background Check: {name}", out, 0xED4245 if blockers or any(t.startswith("FRIEND ON") for _, t in why) else 0x57F287)
    if dates:
        image = await asyncio.to_thread(badge_chart, name, dates, capped)
        await i.followup.send(file=discord.File(image, "badges.png"), ephemeral=True)

@command("compare", "Compare two Roblox users")
async def compare(i: discord.Interaction, first: str, second: str):
    if not await allowed(i, 1): return
    (a, an), (b, bn) = await find(first), await find(second)
    x, y = await profile(a), await profile(b)
    theirs = {g["group"]["id"]: g["role"]["name"] for g in y["groups"]}
    shared = [f"• {g['group']['name']}: {g['role']['name']} / {theirs[g['group']['id']]}"
              for g in x["groups"] if g["group"]["id"] in theirs]
    mutual = sorted(x["friends"] & y["friends"])
    await audit(i, f"compare {an} ({a}) with {bn} ({b})")
    await show(i, f"{an} vs {bn}", [
        *([] if x["friends_known"] and y["friends_known"] else ["⚠️ Friend data incomplete: a list could not be read."]),
        f"Friends with each other: {'Yes' if b in x['friends'] else 'No'}",
        f"Account age (days): {x['age']} / {y['age']}",
        f"Mutual friends: {len(mutual)}",
        *[f"• https://www.roblox.com/users/{m}/profile" for m in mutual],
        "", f"**Shared groups: {len(shared)}**", *shared,
        "", "Overlap alone does not prove two accounts belong to one person."])

@command("add", "Watchlist a user", watch)
async def watch_add(i: discord.Interaction, username: str, reason: app_commands.Range[str, 3, 200]):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    run("INSERT INTO users_flag VALUES(?,?,?) ON CONFLICT (id) DO UPDATE SET reason=EXCLUDED.reason, name=EXCLUDED.name",
        uid, reason, name)
    if suspend_if_needed(uid, ["watchlisted"]):
        await dm_suspended(uid)
    await sync_roles(uid, i)
    await audit(i, f"watchlist add {name} ({uid}): {reason}")
    await i.followup.send(f"🚩 {name} added.", ephemeral=True)

@command("remove", "Remove from watchlist", watch)
async def watch_remove(i: discord.Interaction, username: str):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    run("DELETE FROM users_flag WHERE id=?", uid)
    await sync_roles(uid, i)
    await audit(i, f"watchlist remove {name} ({uid})")
    await i.followup.send(f"Removed {name}.", ephemeral=True)

@command("set", "Flag, watch, clear, federal, exclude or remove (ID or link)", groups)
@app_commands.choices(kind=[app_commands.Choice(name=n, value=n) for n in ("flag", "watch", "cleared", "federal", "exclude", "remove")])
async def group_set(i: discord.Interaction, group: str, kind: str, reason: str = ""):
    if not await allowed(i, 2): return
    found = re.search(r"(?:groups|communities)/(\d{1,18})|^\s*(\d{1,18})\s*$", group)
    if not found:
        return await i.followup.send("Enter a group ID or group link.", ephemeral=True)
    group_id = found.group(1) or found.group(2)
    if kind == "remove":
        run("DELETE FROM groups_list WHERE id=?", int(group_id))
    else:
        run("INSERT INTO groups_list VALUES(?,?,?) ON CONFLICT (id) DO UPDATE SET kind=EXCLUDED.kind, reason=EXCLUDED.reason",
            int(group_id), kind, reason[:200])
    await audit(i, f"group {kind} {group_id} {reason[:200]}")
    await i.followup.send("✅ Saved.", ephemeral=True)

@command("issue", "Issue a clearance (runs a check first)", clear)
@app_commands.choices(level=[app_commands.Choice(name=n, value=n) for n in LEVELS])
async def clear_issue(i: discord.Interaction, username: str, level: str,
                      days: app_commands.Range[int, 0, 3650] = 90, compartments: str = ""):
    if not await allowed(i, 3 if LEVELS.index(level) >= 2 else 2): return
    tags = list(dict.fromkeys(compartments.upper().replace(",", " ").replace("/", " ").split()))
    unknown = [t for t in tags if t not in COMPARTMENTS]
    if unknown:
        return await i.followup.send(f"⛔ Unknown compartment(s): {', '.join(unknown)[:500]}\n"
                                     f"Valid: {', '.join(COMPARTMENTS)}", ephemeral=True)
    uid, name = await find(username)
    await issue(i, uid, name, level, days, " // ".join(tags))

async def issue(i, uid, name, level, days, compartments, request=None):
    """Runs the check and issues. True only if a clearance was issued."""
    if is_self(i, uid):
        await i.followup.send("⛔ You can't issue your own clearance.", ephemeral=True)
        return False
    held = run("SELECT level FROM clearance WHERE id=?", uid)
    if held and LEVELS.index(held[0]["level"]) >= 2 and not is_director(i):
        await i.followup.send("⛔ Only a Director can replace that clearance.", ephemeral=True)
        return False
    blockers = assess(uid, await profile(uid))[5]
    if blockers:
        await audit(i, f"clearance REFUSED {name} ({uid})")
        await i.followup.send(f"⛔ Not issued: {', '.join(blockers)[:1500]}\n{REQUIREMENT}", ephemeral=True)
        return False
    if request and not run("DELETE FROM requests WHERE id=? AND ts=? RETURNING id", uid, request["ts"]):
        await i.followup.send("That request was already handled.", ephemeral=True)
        return False
    expires = int(time.time()) + days * 86400 if days else 0
    run("INSERT INTO clearance VALUES(?,?,?,?,?,'ACTIVE',?,0) ON CONFLICT (id) DO UPDATE SET "
        "name=EXCLUDED.name, level=EXCLUDED.level, tags=EXCLUDED.tags, expires=EXCLUDED.expires, "
        "status='ACTIVE', by_id=EXCLUDED.by_id, warned=0",
        uid, name, level, compartments[:200], expires, i.user.id)
    run("DELETE FROM temp_tags WHERE id=?", uid)
    run("DELETE FROM ranks WHERE id=?", uid)  # fresh rank baseline
    await sync_roles(uid, i)
    await audit(i, f"clearance issue {name} ({uid}) {level} {compartments[:200]} days={days}")
    await i.followup.send(f"✅ Clearance issued to {name}\n{clearance_text(uid)}", ephemeral=True)
    return True

@clear_issue.autocomplete("compartments")
async def compartment_choices(i: discord.Interaction, current: str):
    words = current.upper().replace(",", " ").replace("/", " ").split()
    typing = words.pop() if words and current[-1] not in " ,/" else ""
    if typing in COMPARTMENTS:
        words, typing = words + [typing], ""
    options = [" ".join(words + [c]) for c in COMPARTMENTS if c not in words and c.startswith(typing)]
    return [app_commands.Choice(name=o, value=o) for o in options[:25] if len(o) <= 100]

@command("compartments", "List valid compartments", clear)
async def compartment_list(i: discord.Interaction):
    if not await allowed(i, 1): return
    await i.followup.send(", ".join(COMPARTMENTS), ephemeral=True)

@command("revoke", "Revoke a clearance", clear)
async def clear_revoke(i: discord.Interaction, username: str, reason: str):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    held = run("SELECT level FROM clearance WHERE id=?", uid)
    if held and LEVELS.index(held[0]["level"]) >= 2 and not is_director(i):
        return await i.followup.send("⛔ Only a Director can revoke that level.", ephemeral=True)
    if not held:
        return await i.followup.send("No clearance on record.", ephemeral=True)
    run("UPDATE clearance SET status='REVOKED' WHERE id=?", uid)
    await sync_roles(uid, i)
    await audit(i, f"clearance revoke {name} ({uid}): {reason[:200]}")
    await i.followup.send(clearance_text(uid), ephemeral=True)

@command("view", "View a clearance", clear)
async def clear_view(i: discord.Interaction, username: str):
    if not await allowed(i, 1): return
    uid, name = await find(username)
    await audit(i, f"clearance view {name} ({uid})")
    await i.followup.send(f"**{name}**\n{clearance_text(uid)}", ephemeral=True)

@command("view", "Recent audit entries", log)
async def audit_view(i: discord.Interaction):
    if not await allowed(i, 3): return
    rows = run("SELECT * FROM audit ORDER BY n DESC LIMIT 100")
    await show(i, "Audit log", [entry(r) for r in rows] or ["Empty."])

@command("verify", "Check the audit log for tampering", log)
async def audit_verify(i: discord.Interaction):
    if not await allowed(i, 3): return
    prev = ""
    for n, r in enumerate(run("SELECT * FROM audit ORDER BY n"), 1):
        if r["n"] != n or not hmac.compare_digest(r["hash"], sign(prev, r["ts"], r["actor"], r["action"])):
            return await i.followup.send(f"🚨 Log altered at entry {n}.", ephemeral=True)
        prev = r["hash"]
    await i.followup.send("✅ Chain intact. Compare the latest hash with the log channel.", ephemeral=True)

# ---------- Lists ----------
@command("list", "Show watchlisted users", watch)
async def watch_list(i: discord.Interaction):
    if not await allowed(i, 1): return
    rows, names = run("SELECT * FROM users_flag"), {}
    for k in range(0, len(rows), 100):
        d = await api("https://users.roblox.com/v1/users",
                      {"userIds": [r["id"] for r in rows[k:k+100]], "excludeBannedUsers": False}, optional=True)
        names.update({u["id"]: u["name"] for u in d["data"]} if d else {})
    await audit(i, "watchlist list")
    await show(i, f"Watchlist ({len(rows)})",
               [f"🚩 **{names.get(r['id'], 'Unknown')}** ({r['id']}): {r['reason']}" for r in rows] or ["Empty."])

@command("list", "Show flagged and cleared groups", groups)
async def group_list(i: discord.Interaction):
    if not await allowed(i, 1): return
    rows, names = run("SELECT * FROM groups_list ORDER BY kind DESC"), {}
    for k in range(0, len(rows), 100):
        ids = ",".join(str(r["id"]) for r in rows[k:k+100])
        d = await api(f"https://groups.roblox.com/v2/groups?groupIds={ids}", optional=True)
        names.update({g["id"]: g["name"] for g in d["data"]} if d else {})
    await audit(i, "group list")
    await show(i, f"Groups ({len(rows)})",
               [f"{dict(flag='🚩', watch='👁️', federal='🦅', exclude='⛔').get(r['kind'], '✅')} {link(r['id'], names.get(r['id'], 'Unknown'))} ({r['id']}) {r['reason']}"
                for r in rows] or ["Empty."])

@command("list", "All clearances, soonest expiry first", clear)
async def clear_list(i: discord.Interaction):
    if not await allowed(i, 2): return
    rows = run("SELECT * FROM clearance ORDER BY NULLIF(expires,0) NULLS LAST")
    await audit(i, "clearance list")
    await show(i, f"Clearances ({len(rows)})",
               [f"**{r['name']}**: {clearance_text(r['id'])}" for r in rows] or ["None."])

@command("history", "Audit history for one user", clear)
async def clear_history(i: discord.Interaction, username: str):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    rows = run("SELECT * FROM audit WHERE strpos(action, ?) > 0 ORDER BY n DESC LIMIT 50", f"({uid})")
    await audit(i, f"clearance history {name}")
    await show(i, f"History: {name}",
               [entry(r) for r in rows] or ["None."])

def clearance_problems(uid, level=None, compartment=None):
    r = run("SELECT * FROM clearance WHERE id=?", uid)
    if not r:
        return ["no clearance on record"]
    c, problems = r[0], []
    if c["status"] != "ACTIVE":
        problems.append(f"status is {c['status']}")
    elif c["expires"] and c["expires"] < time.time():
        problems.append("expired")
    if run("SELECT 1 FROM users_flag WHERE id=?", uid):
        problems.append("on the watchlist")
    if level and LEVELS.index(c["level"]) < LEVELS.index(level):
        problems.append(f"level is below {level}")
    if compartment and compartment not in c["tags"].split(" // ") + [t["tag"] for t in temp_tags(uid)]:
        problems.append(f"missing compartment {compartment}")
    return problems

@command("check", "Is this person cleared? live=True also checks Roblox now", clear)
@app_commands.choices(level=[app_commands.Choice(name=n, value=n) for n in LEVELS],
                      compartment=[app_commands.Choice(name=n, value=n) for n in COMPARTMENTS])
async def clear_check(i: discord.Interaction, username: str, level: str = None, compartment: str = None,
                      live: bool = False):
    if not await allowed(i, 1): return
    uid, name = await find(username)
    found, suspended = [], False
    if live:
        found = assess(uid, await profile(uid))[5]
        suspended = suspend_if_needed(uid, found)
        await sync_roles(uid, i)
        if suspended:
            await dm_suspended(uid)
    problems = list(dict.fromkeys(clearance_problems(uid, level, compartment) + found))
    await audit(i, f"clearance check {name} ({uid}) {level or ''} {compartment or ''}: "
                   f"{'FAIL' if problems else 'PASS'}" + (" clearance SUSPENDED" if suspended else ""))
    verdict = f"⛔ **NOT CLEARED**: {', '.join(problems)[:1500]}" if problems else "✅ **CLEARED**"
    basis = "Checked against Roblox just now." if live else "Records only. Use live:True to check Roblox now."
    await i.followup.send(f"**{name}**\n{verdict}\n{clearance_text(uid)}\n-# {basis}", ephemeral=True)

@command("roster", "Check up to 20 usernames at once (records only)", clear)
@app_commands.choices(level=[app_commands.Choice(name=n, value=n) for n in LEVELS],
                      compartment=[app_commands.Choice(name=n, value=n) for n in COMPARTMENTS])
async def clear_roster(i: discord.Interaction, usernames: str, level: str = None, compartment: str = None):
    if not await allowed(i, 1): return
    wanted = list(dict.fromkeys(usernames.replace(",", " ").split()))
    if not wanted or len(wanted) > 20:
        return await i.followup.send("Enter 1 to 20 usernames, separated by spaces or commas.", ephemeral=True)
    lines, logged, passed = [], [], 0
    for username in wanted:
        try:
            uid, name = await find(username)
        except RuntimeError as e:
            lines.append(f"❓ **{username[:40]}**: {e}")
            continue
        problems = clearance_problems(uid, level, compartment)
        passed += not problems
        lines.append(f"⛔ **{name}**: {', '.join(problems)}" if problems else f"✅ **{name}**")
        logged.append(f"{name} ({uid}) {'FAIL' if problems else 'PASS'}")
    await audit(i, f"clearance roster {level or ''} {compartment or ''}: {', '.join(logged)}"[:1800])
    await show(i, f"Roster: {passed}/{len(wanted)} cleared", lines)

@command("renew", "Extend a clearance (runs a check first)", clear)
async def clear_renew(i: discord.Interaction, username: str, days: app_commands.Range[int, 1, 3650] = 90):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    if is_self(i, uid):
        return await i.followup.send("⛔ You can't change your own clearance.", ephemeral=True)
    held = run("SELECT * FROM clearance WHERE id=?", uid)
    if not held:
        return await i.followup.send("No clearance on record. Use /clearance issue.", ephemeral=True)
    c = held[0]
    if LEVELS.index(c["level"]) >= 2 and not is_director(i):
        return await i.followup.send("⛔ Only a Director can renew that level.", ephemeral=True)
    if c["status"] not in ("ACTIVE", "EXPIRED"):
        return await i.followup.send(f"⛔ Status is {c['status']}. Use /clearance issue to grant it again.", ephemeral=True)
    if not c["expires"]:
        return await i.followup.send("That clearance never expires.", ephemeral=True)
    blockers = assess(uid, await profile(uid))[5]
    if blockers:
        suspended = suspend_if_needed(uid, blockers)
        await sync_roles(uid, i)
        if suspended:
            await dm_suspended(uid)
        await audit(i, f"clearance renew REFUSED {name} ({uid})" + (" clearance SUSPENDED" if suspended else ""))
        return await i.followup.send(f"⛔ Not renewed: {', '.join(blockers)[:1500]}\n{REQUIREMENT}", ephemeral=True)
    expires = max(int(time.time()), c["expires"]) + days * 86400
    # the status condition stops a revoke made during the check from being undone
    done = run("UPDATE clearance SET status='ACTIVE', expires=?, by_id=?, warned=0 "
               "WHERE id=? AND status IN ('ACTIVE','EXPIRED') RETURNING id", expires, i.user.id, uid)
    if not done:
        return await i.followup.send("⛔ The clearance changed during the check. Nothing was renewed.", ephemeral=True)
    await sync_roles(uid, i)
    await audit(i, f"clearance renew {name} ({uid}) days={days}")
    await i.followup.send(f"✅ Renewed {name}\n{clearance_text(uid)}", ephemeral=True)

@command("expiring", "Active clearances that expire soon", clear)
async def clear_expiring(i: discord.Interaction, days: app_commands.Range[int, 1, 365] = 30):
    if not await allowed(i, 2): return
    now = int(time.time())
    rows = run("SELECT * FROM clearance WHERE status='ACTIVE' AND expires>? AND expires<=? ORDER BY expires",
               now, now + days * 86400)
    await audit(i, f"clearance expiring days={days}")
    await show(i, f"Expiring within {days} days ({len(rows)})",
               [f"**{r['name']}**: {r['level']}, <t:{r['expires']}:R>" for r in rows] or ["None."])

@command("help", "List the bot's commands")
async def help_command(i: discord.Interaction):
    if not await allowed(i, 1): return
    lines = []
    for c in bot.tree.get_commands(guild=GUILD):
        for sub in getattr(c, "commands", [c]):
            lines.append(f"`/{sub.qualified_name}` {sub.description}")
    await show(i, "Commands", sorted(lines))

@command("status", "Is the bot set up and working?")
async def status_command(i: discord.Interaction):
    if not await allowed(i, 2): return
    def mark(ok, text): return f"{'✅' if ok else '⚠️'} {text}"
    channel = bot.get_channel(cfg("log") or 0)
    can_post = bool(channel) and channel.permissions_for(channel.guild.me).send_messages
    active = run("SELECT COUNT(*) AS c FROM clearance WHERE status='ACTIVE'")[0]["c"]
    nxt = autoscan.next_iteration
    out = [mark(all(cfg(k) for k in ("analyst", "leadership", "director")), "Staff roles set"),
           mark(can_post, "Log channel can be posted to"),
           mark(bool(os.environ.get("ROBLOX_API_KEY")), "Roblox API key present (not tested)"),
           mark(bool(run("SELECT 1 FROM groups_list WHERE kind='federal'")), "Federal main group set"),
           mark(autoscan.is_running(), "Auto-scan running" + (f", next <t:{int(nxt.timestamp())}:R>" if nxt else "")),
           f"Active clearances: {active}"]
    await i.followup.send("\n".join(out), ephemeral=True)

notes = group("note")

@command("add", "Add a staff note about a user", notes)
async def note_add(i: discord.Interaction, username: str, note: app_commands.Range[str, 3, 400]):
    if not await allowed(i, 1): return
    uid, name = await find(username)
    run("INSERT INTO notes VALUES(?,?,?,?)", uid, int(time.time()), i.user.id, note)
    await audit(i, f"note add {name} ({uid})")
    await i.followup.send("✅ Note saved.", ephemeral=True)

@command("view", "View notes about a user", notes)
async def note_view(i: discord.Interaction, username: str):
    if not await allowed(i, 1): return
    uid, name = await find(username)
    rows = run("SELECT * FROM notes WHERE id=? ORDER BY ts DESC", uid)
    await audit(i, f"note view {name} ({uid})")
    await show(i, f"Notes: {name}",
               [f"<t:{r['ts']}:f> <@{r['by_id']}>: {r['note']}" for r in rows] or ["No notes."])

@command("reinstate", "Restore a suspended clearance (runs a check first)", clear)
async def clear_reinstate(i: discord.Interaction, username: str, reason: app_commands.Range[str, 3, 200]):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    held = run("SELECT * FROM clearance WHERE id=?", uid)
    if not held or held[0]["status"] != "SUSPENDED":
        return await i.followup.send("Only a SUSPENDED clearance can be reinstated.", ephemeral=True)
    c = held[0]
    if LEVELS.index(c["level"]) >= 2 and not is_director(i):
        return await i.followup.send("⛔ Only a Director can reinstate that level.", ephemeral=True)
    if run("SELECT 1 FROM links WHERE discord_id=? AND roblox_id=?", i.user.id, uid):
        return await i.followup.send("⛔ You can't reinstate your own clearance.", ephemeral=True)
    if c["expires"] and c["expires"] <= time.time():
        return await i.followup.send("It has expired. Use /clearance issue.", ephemeral=True)
    blockers = assess(uid, await profile(uid))[5]
    if blockers:
        await audit(i, f"clearance reinstate REFUSED {name} ({uid})")
        return await i.followup.send(f"⛔ Not reinstated: {', '.join(blockers)[:1500]}", ephemeral=True)
    if not run("UPDATE clearance SET status='ACTIVE' WHERE id=? AND status='SUSPENDED' RETURNING id", uid):
        return await i.followup.send("⛔ The clearance changed during the check.", ephemeral=True)
    await sync_roles(uid, i)
    await audit(i, f"clearance reinstate {name} ({uid}): {reason}")
    await i.followup.send(f"✅ Reinstated {name}\n{clearance_text(uid)}", ephemeral=True)

@command("suspend", "Pause a clearance and DM the person (they see the reason)", clear)
async def clear_suspend(i: discord.Interaction, username: str, reason: app_commands.Range[str, 3, 200]):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    held = run("SELECT level FROM clearance WHERE id=?", uid)
    if held and LEVELS.index(held[0]["level"]) >= 2 and not is_director(i):
        return await i.followup.send("⛔ Only a Director can suspend that level.", ephemeral=True)
    if not run("UPDATE clearance SET status='SUSPENDED' WHERE id=? AND status='ACTIVE' RETURNING id", uid):
        return await i.followup.send("No active clearance to suspend.", ephemeral=True)
    await sync_roles(uid, i)
    sent = await dm_suspended(uid, reason)
    await audit(i, f"clearance suspend {name} ({uid}): {reason}")
    note = "They were sent a DM." if sent else "⚠️ No DM sent (not linked, or their DMs are closed)."
    await i.followup.send(f"⏸️ Suspended {name}. {note}", ephemeral=True)

@command("grant", "Temporary compartment. days=0 removes it", clear)
@app_commands.choices(compartment=[app_commands.Choice(name=n, value=n) for n in COMPARTMENTS])
async def clear_grant(i: discord.Interaction, username: str, compartment: str, days: app_commands.Range[int, 0, 365]):
    if not await allowed(i, 2): return
    uid, name = await find(username)
    if is_self(i, uid):
        return await i.followup.send("⛔ You can't change your own clearance.", ephemeral=True)
    held = run("SELECT level, status, expires FROM clearance WHERE id=?", uid)
    if not held:
        return await i.followup.send("No clearance on record.", ephemeral=True)
    if LEVELS.index(held[0]["level"]) >= 2 and not is_director(i):
        return await i.followup.send("⛔ Only a Director can change that level.", ephemeral=True)
    if days:
        if clearance_problems(uid):
            return await i.followup.send(f"⛔ Not cleared: {', '.join(clearance_problems(uid))}", ephemeral=True)
        run("INSERT INTO temp_tags VALUES(?,?,?) ON CONFLICT (id, tag) DO UPDATE SET expires=EXCLUDED.expires",
            uid, compartment, int(time.time()) + days * 86400)
    else:
        run("DELETE FROM temp_tags WHERE id=? AND tag=?", uid, compartment)
    await audit(i, f"clearance grant {name} ({uid}) {compartment} days={days}")
    await i.followup.send(f"**{name}**\n{clearance_text(uid)}", ephemeral=True)

@command("bulk", "Watchlist up to 20 users with one reason", watch)
async def watch_bulk(i: discord.Interaction, usernames: str, reason: app_commands.Range[str, 3, 200]):
    if not await allowed(i, 2): return
    wanted = list(dict.fromkeys(usernames.replace(",", " ").split()))
    if not wanted or len(wanted) > 20:
        return await i.followup.send("Enter 1 to 20 usernames, separated by spaces or commas.", ephemeral=True)
    lines = []
    for username in wanted:
        try:
            uid, name = await find(username)
        except RuntimeError as e:
            lines.append(f"❓ **{username[:40]}**: {e}")
            continue
        run("INSERT INTO users_flag VALUES(?,?,?) ON CONFLICT (id) DO UPDATE SET reason=EXCLUDED.reason, name=EXCLUDED.name",
            uid, reason, name)
        if suspend_if_needed(uid, ["watchlisted"]):
            await dm_suspended(uid)
        await sync_roles(uid, i)
        await audit(i, f"watchlist add {name} ({uid}): {reason}")
        lines.append(f"🚩 **{name}** added")
    await show(i, "Bulk watchlist", lines)

# ---------- Linking Discord to Roblox ----------
verify = group("verify")
WORDS = ("apple river cloud tiger maple stone ocean candle garden rocket silver forest "
         "pencil window bridge planet orange violin meadow lantern pepper harbor copper falcon").split()

@command("start", "Link your Roblox account", verify)
async def verify_start(i: discord.Interaction, username: str):
    await i.response.defer(ephemeral=True)
    uid, name = await find(username)
    code = " ".join(secrets.choice(WORDS) for _ in range(6))
    run("INSERT INTO pending VALUES(?,?,?,?,?) ON CONFLICT (discord_id) DO UPDATE SET roblox_id=EXCLUDED.roblox_id, "
        "name=EXCLUDED.name, code=EXCLUDED.code, expires=EXCLUDED.expires", i.user.id, uid, name, code, int(time.time()) + 1800)
    await i.followup.send(f"Put this in the **About** section of {name}'s Roblox profile:\n`{code}`\n"
                          "Then run `/verify confirm` within 30 minutes.", ephemeral=True)

@command("confirm", "Finish linking after adding the code", verify)
async def verify_confirm(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    r = run("SELECT * FROM pending WHERE discord_id=? AND expires>?", i.user.id, int(time.time()))
    if not r:
        return await i.followup.send("Run `/verify start` first (codes last 30 minutes).", ephemeral=True)
    uid, name = r[0]["roblox_id"], r[0]["name"]
    info = await api(f"https://users.roblox.com/v1/users/{uid}")
    if r[0]["code"] not in (info.get("description") or "").lower():
        return await i.followup.send("Code not found on that profile. Save it, wait a minute and try again.", ephemeral=True)
    old = run("SELECT * FROM links WHERE discord_id=? OR roblox_id=?", i.user.id, uid)
    run("DELETE FROM links WHERE discord_id=? OR roblox_id=?", i.user.id, uid)
    run("INSERT INTO links VALUES(?,?,?)", i.user.id, uid, name)
    run("DELETE FROM pending WHERE discord_id=?", i.user.id)
    for o in old:  # take roles off the previous link
        if o["discord_id"] != i.user.id:
            await sync_member(o["discord_id"], 0)
    await sync_roles(uid, i)
    await audit(i, f"link {name} ({uid})")
    await i.followup.send(f"✅ Linked to {name}. You can remove the code now.", ephemeral=True)

@command("whois", "Which Roblox account is a member linked to?", verify)
async def verify_whois(i: discord.Interaction, member: discord.Member):
    if not await allowed(i, 1): return
    r = run("SELECT * FROM links WHERE discord_id=?", member.id)
    await audit(i, f"whois {member.id}")
    await i.followup.send(f"{r[0]['name']} ({r[0]['roblox_id']})\n{clearance_text(r[0]['roblox_id'])}"
                          if r else "Not linked.", ephemeral=True)

@command("unlink", "Remove a member's link and clearance roles", verify)
async def verify_unlink(i: discord.Interaction, member: discord.Member):
    if not await allowed(i, 2): return
    if member.id == i.user.id:
        return await i.followup.send("⛔ Ask someone else to unlink you.", ephemeral=True)
    if not await sync_member(member.id, 0):
        return await i.followup.send("⚠️ Their roles could not be removed, so the link was kept.", ephemeral=True)
    run("DELETE FROM links WHERE discord_id=?", member.id)
    await audit(i, f"unlink {member.id}")
    await i.followup.send("✅ Unlinked.", ephemeral=True)

@command("clearance_roles", "Set the Discord role for each clearance level", setup)
async def setup_clearance_roles(i: discord.Interaction, confidential: discord.Role, secret: discord.Role,
                                top_secret: discord.Role, ts_sci: discord.Role):
    if not i.user.guild_permissions.administrator:
        return await i.response.send_message("⛔ Admins only.", ephemeral=True)
    roles = (confidential, secret, top_secret, ts_sci)
    staff = {cfg(k) for k in ("analyst", "leadership", "director")}
    bad = [r.name for r in roles if r.id in staff or r.permissions.administrator or not r.is_assignable()]
    if bad:
        return await i.response.send_message(
            f"⛔ Can't use: {', '.join(bad)}. Pick roles below the bot's role, not staff or admin roles, "
            "and give the bot Manage Roles.", ephemeral=True)
    await i.response.defer(ephemeral=True)
    for n, r in enumerate(roles):
        run("INSERT INTO config VALUES(?,?) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v", f"role_{n}", r.id)
    await audit(i, "changed clearance roles")
    await i.followup.send("✅ Saved. Roles update on the next change or auto-scan.", ephemeral=True)

@command("backup", "Download a copy of the database")
async def backup(i: discord.Interaction):
    if not await allowed(i, 3): return
    data = {t: run("SELECT * FROM " + t) for t in
            ("config", "users_flag", "groups_list", "clearance", "audit", "notes", "links", "temp_tags", "ranks", "requests")}
    await audit(i, "database backup")
    file = discord.File(io.BytesIO(gzip.compress(json.dumps(data).encode())), "backup.json.gz")
    await i.followup.send("Keep this private.", file=file, ephemeral=True)

# ---------- Keep-alive page for the pinger ----------
async def start_web():
    app = web.Application()
    app.router.add_get("/", lambda _: web.Response(text="ok"))
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", int(os.environ.get("PORT", 10000))).start()

# ---------- Requests ----------
@command("myclearance", "See your own clearance")
async def my_clearance(i: discord.Interaction):
    await i.response.defer(ephemeral=True)
    r = run("SELECT * FROM links WHERE discord_id=?", i.user.id)
    await i.followup.send(f"**{r[0]['name']}**\n{clearance_text(r[0]['roblox_id'])}" if r
                          else "Link your account first with `/verify start`.", ephemeral=True)

requests = group("request")

@command("clearance", "Ask leadership for a clearance", requests)
@app_commands.choices(level=[app_commands.Choice(name=n, value=n) for n in LEVELS])
async def request_clearance(i: discord.Interaction, level: str, reason: app_commands.Range[str, 3, 200]):
    await i.response.defer(ephemeral=True)
    r = run("SELECT * FROM links WHERE discord_id=?", i.user.id)
    if not r:
        return await i.followup.send("Link your account first with `/verify start`.", ephemeral=True)
    uid, name = r[0]["roblox_id"], r[0]["name"]
    if not run("INSERT INTO requests VALUES(?,?,?,?,?) ON CONFLICT (id) DO NOTHING RETURNING id",
               uid, i.user.id, level, reason, int(time.time())):
        return await i.followup.send("You already have a request waiting.", ephemeral=True)
    await audit(i, f"clearance request {name} ({uid}) {level}: {reason}")
    await alert(f"📨 {name} requests {level}. Use /request approve or /request deny.")
    await i.followup.send("✅ Request sent.", ephemeral=True)

@command("list", "Clearance requests waiting for a decision", requests)
async def request_list(i: discord.Interaction):
    if not await allowed(i, 2): return
    rows = run("SELECT r.*, l.name FROM requests r LEFT JOIN links l ON l.roblox_id=r.id ORDER BY r.ts")
    await audit(i, "request list")
    await show(i, f"Requests ({len(rows)})",
               [f"**{r['name'] or r['id']}**: {r['level']}, <t:{r['ts']}:R>\n└ {r['reason']}" for r in rows] or ["None."])

async def pending_request(i, username):
    """Checks rank and finds the request. Returns (uid, name, request) or None."""
    if not await allowed(i, 2): return None
    uid, name = await find(username)
    r = run("SELECT * FROM requests WHERE id=?", uid)
    if not r:
        await i.followup.send("No request waiting for that user.", ephemeral=True)
    elif LEVELS.index(r[0]["level"]) >= 2 and not is_director(i):
        await i.followup.send("⛔ Only a Director can decide that level.", ephemeral=True)
    elif r[0]["discord_id"] == i.user.id or is_self(i, uid):
        await i.followup.send("⛔ You can't decide your own request.", ephemeral=True)
    else:
        return uid, name, r[0]

@command("approve", "Approve a request (runs a check first)", requests)
async def request_approve(i: discord.Interaction, username: str, days: app_commands.Range[int, 0, 3650] = 90):
    found = await pending_request(i, username)
    if not found: return
    uid, name, r = found
    if not run("SELECT 1 FROM links WHERE discord_id=? AND roblox_id=?", r["discord_id"], uid):
        run("DELETE FROM requests WHERE id=?", uid)
        return await i.followup.send("They are no longer linked, so the request was removed.", ephemeral=True)
    if await issue(i, uid, name, r["level"], days, "", request=r):
        await dm(r["discord_id"], f"✅ Your {r['level']} clearance request was approved.")

@command("deny", "Deny a request and DM the reason", requests)
async def request_deny(i: discord.Interaction, username: str, reason: app_commands.Range[str, 3, 200]):
    found = await pending_request(i, username)
    if not found: return
    uid, name, r = found
    run("DELETE FROM requests WHERE id=?", uid)
    await audit(i, f"request deny {name} ({uid}): {reason}")
    sent = await dm(r["discord_id"], f"🚫 Your {r['level']} clearance request was denied.\nReason: {reason}")
    await i.followup.send("Denied." + ("" if sent else " ⚠️ The DM could not be sent."), ephemeral=True)

# ---------- Rank watch ----------
async def rank_watch(uid, name, groups):
    held = {g["group"]["id"]: g["role"]["name"] for g in groups}
    for m in run("SELECT id FROM groups_list WHERE kind='federal'"):
        now = held.get(m["id"], "")  # empty = not in the group
        old = run("SELECT rank FROM ranks WHERE id=? AND group_id=?", uid, m["id"])
        run("INSERT INTO ranks VALUES(?,?,?) ON CONFLICT (id, group_id) DO UPDATE SET rank=EXCLUDED.rank", uid, m["id"], now)
        if old and old[0]["rank"] != now:
            change = f"{name} ({uid}): {old[0]['rank'] or 'not a member'} → {now or 'left the group'}"
            await record(bot.user.id, f"rank change {change}")
            await alert(f"🎖️ Rank change for cleared member {change}")

# ---------- Auto-scan ----------
@tasks.loop(hours=6)
async def autoscan():
    now = int(time.time())
    for r in run("UPDATE clearance SET status='EXPIRED' WHERE status='ACTIVE' AND expires>0 "
                 "AND expires<=? RETURNING id,name", now):
        await record(bot.user.id, f"⌛ EXPIRED {r['name']} ({r['id']})")
    for r in run("SELECT * FROM links"):  # first, so expired roles go without waiting for the scan
        await sync_member(r["discord_id"], r["roblox_id"])
    for r in run("UPDATE clearance SET warned=1 WHERE status='ACTIVE' AND warned=0 AND expires>0 "
                 "AND expires<=? RETURNING id,name,expires", now + 7 * 86400):
        await record(bot.user.id, f"⏰ {r['name']} ({r['id']}) expires <t:{r['expires']}:R>")
        for link_row in run("SELECT discord_id FROM links WHERE roblox_id=?", r["id"]):
            await dm(link_row["discord_id"], f"⏰ Your clearance expires <t:{r['expires']}:R>.")
    rows = run("SELECT id,name FROM clearance WHERE status='ACTIVE' AND (expires=0 OR expires>?)",
               int(time.time()))
    failed = 0
    for r in rows:
        try:
            p = await profile(r["id"])
            await rank_watch(r["id"], r["name"], p["groups"])
            blockers = assess(r["id"], p)[5]
            if suspend_if_needed(r["id"], blockers):
                await record(bot.user.id, f"🚨 AUTO-SUSPENDED {r['name']} ({r['id']}): {', '.join(blockers)[:1500]}")
                await sync_roles(r["id"])
                await dm_suspended(r["id"])
                await alert(f"🚨 AUTO-SUSPENDED **{r['name']}**: {', '.join(blockers)}. "
                            "Review with /bgc, then /clearance reinstate if it's a mistake.")
        except Exception as e:
            failed += 1
            print("autoscan", r["id"], repr(e))
        await asyncio.sleep(5)  # stay under Roblox rate limits
    if failed:
        await record(bot.user.id, f"autoscan could not check {failed} of {len(rows)} clearances")
        await alert(f"⚠️ Auto-scan could not check {failed} of {len(rows)} clearances.")

@autoscan.before_loop
async def before_autoscan():
    await bot.wait_until_ready()

@bot.tree.error
async def on_error(i, error):
    cause = getattr(error, "original", error)
    text = str(cause) if isinstance(cause, RuntimeError) else "Something went wrong, check the console."
    if not isinstance(cause, RuntimeError):
        print(repr(cause))
    send = i.followup.send if i.response.is_done() else i.response.send_message
    await send(f"⚠️ {text}", ephemeral=True)

bot.run(os.environ["DISCORD_TOKEN"])
