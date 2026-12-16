# Build Six: Platform Rewrite

Marisol Fenn's running tally from Build Five's case file didn't get a
chance to grow by natural causes. Someone read it. That's the part
that surprised her -- not that a number existed counting every
infrastructure decision Palimpsest Retail had never finished
defending, but that an actual executive opened the file, looked at
the number, and decided the correct response was to replace the
number with a different word. Not "pivot." Not "push." The all-caps
memo that went out to the whole engineering org called Build Six a
**platform rewrite**, ground-up, the real one this time, and Marisol
got cc'd on it along with everyone else, as if the audit she'd just
finished hadn't happened at all.

She reads the rewrite's own internal migration notes before she reads
a single line of new code, because that's what the last five builds
taught her to do first. They are, as always, more honest than the
all-hands memo. "Ground-up, allegedly," is how the engineer who
actually wrote the notes put it, unprompted, in a bullet point nobody
asked for. Underneath that: the same per-account API, the same
account ID 2 still sitting there since Build One, the same internal
control-plane bound to loopback and trusted completely by whatever
inside the container can reach it. The rewrite didn't start from
nothing. It started from Build Five's `git log`, with the nouns
changed and a chunk of the old endpoints just... still running,
unmentioned, because deleting a working endpoint takes a ticket and
writing a new one that does the same thing under a different name
does not.

The engagement letter for this one is about exactly three things,
all genuinely new this time: a "restore my saved cart" feature that
survived a design review by someone asking "can we just serialize the
whole cart object, it'll be faster" and nobody in the room asking
*how*; a "preview this email template" tool for sellers that renders
whatever text a seller pastes in through the same templating engine
that renders the rest of the site, because reusing the renderer felt
efficient; and an "account preferences" endpoint whose recursive
settings-merge function was written by someone who'd clearly read
about a famous JavaScript bug once and ported the shape of it into
Python without ever establishing that Python's own object model needed
the same kind of defending. It didn't stop it from happening anyway --
a shared default object, handed out by reference instead of by copy,
is every bit as poisonable as a prototype chain, just with a less
famous name.

All three pan out, worse than advertised. The cart-restore feature
doesn't survive contact with an actual base64 blob built to do
something other than hold a cart -- Python's pickle format doesn't
distinguish "data" from "a program to run" once you hand it to
something willing to unpickle whatever arrives, and this feature is
exactly that willing. The template preview doesn't just interpolate a
seller's name into a greeting; it evaluates Jinja2 expressions with
the exact same privileges the server itself has, which turns out to
include every builtin Python ships with, reachable from inside the
template sandbox that was never actually built. The preferences
endpoint doesn't scope its merge to the account that's nominally
making the request, and it doesn't block a literal `__proto__` key
from reaching straight into the one shared defaults object every new
account silently inherits from -- so one unrelated account's
"preference update" quietly makes every other account's dashboard
believe it's talking to an administrator.

That's the brief, and Marisol would almost call it a clean one if the
rest of the building weren't still standing exactly where she left
it. The same archived migration-notes file that told her about the
cart-restore feature in the first place is still served to anyone who
asks, still naming account ID 2, still describing the internal
control-plane's loopback address like that's a security boundary and
not a routing detail -- and the account endpoint it points at still
answers anyone, with credentials happily allowed from whatever origin
claims to be asking, exactly like every build before this one. Only
now that same account response holds the token back; getting the
actual secret out of it takes one more step than it used to; an
SSRF through a webhook-verifier that trusts URLs the same way every
build's webhook-shaped feature has. The same search box that used to
leak seller exports now leaks platform exports instead, still by the
same injectable string concatenation, still landing on the same
unrestricted download endpoint, still pointed at a disguised file an
image-upload feature accepted without ever checking what was actually
inside it. The bulk catalog importer that build Five shipped with
external entities turned fully on is still running, completely
unfixed, and it turns out to be a second way into that exact same
disguised-file secret, not a new one -- a short-cut nobody built on
purpose but nobody closed either.

The review field still renders back exactly what's typed into it. The
"verify seller" action still changes state on a bare GET with no
token and no frame protection. The credits ledger still trusts a
shopper's own arithmetic. And the ping diagnostic that Build Five
shipped to debug supplier connectivity still shells out to a string
built from whatever host the caller supplies -- which means it's now
also a second way to the exact same admin-gated secret the stored-XSS
chain unlocks, sitting there since the last audit, waiting for anyone
who'd rather not bother with a browser-based admin bot at all.

Marisol's case file for Build Six has two sections this time, for the
first time. One titled "What's actually new," three items long, each
one a real, serious, independently exploitable bug that didn't exist
in any earlier build. One titled, in her own handwriting, "What's
still here," thirteen items long and growing only because she keeps
discovering the same old bug wearing a different variable name. She
doesn't file this version with a question or a tally anymore. She
files it with a note to herself, underlined once: the company didn't
rewrite the platform. It rewrote the word for not finishing the audit.
