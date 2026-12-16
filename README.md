# Palimpsest Retail -- Build Six: Platform Rewrite

![banner](banner.jpeg)

**Difficulty: Legendary tier.** The sixth box of **Palimpsest
Retail**, an 8-tier web-vulnerability game -- a separate ladder from
[The Halcyon Protocol](https://github.com/A3lxq?tab=repositories&q=synnefo-)
series, telling one escalating security audit of a fictional
e-commerce platform that's been relaunched eight times in eight years
and never once decommissioned the previous build.

This box: Palimpsest Retail calls Build Six a "ground-up platform
rewrite." A "restore my saved cart" feature round-trips a base64
pickle blob through an unrestricted `pickle.loads()` (insecure
deserialization), a "preview this seller email template" feature
renders attacker-supplied Jinja2 straight through
`render_template_string()` with no sandbox at all (SSTI), and an
"account preferences" endpoint recursively merges attacker JSON into
a *shared* defaults object with no guard on any key name, including a
`__proto__` escape hatch -- a Python-native analogue of prototype
pollution that lets one account's update poison another account's
"is_admin" fallback. All new. All documented. Leaking credentials, an
SSH foothold, and a sudo/GTFOBins (`tar`) privilege escalation.
10 real flags, no decoys.

> "Every relaunch, Marisol gets handed a new word for the same old
> shortcuts. This one's 'rewrite.'" — see [`STORY.md`](STORY.md) for
> the full case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source
(`docker/Dockerfile`, `docker/entrypoint.sh`, the per-team
`CTF_SECRET`/HMAC flag scheme) which the orchestrator pulls in as a git
submodule under its own `boxes-src/palimpsest-legendary-platformrewrite/`.

To build and run it standalone for testing (run from this repo's root):
```bash
docker build -t ctf-boxes/palimpsest-legendary-platformrewrite:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 -p 22:22 \
    ctf-boxes/palimpsest-legendary-platformrewrite:latest
```

It's also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flag format

`HLC{xxxxxxxxxx}` — submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- Some things in this box are honeypots — red herrings that cost you time,
  not flags. Nothing shaped like a flag is fake.
- Don't attack this box over a shared or public network.

## More

- [`STORY.md`](STORY.md) — the in-universe case file
