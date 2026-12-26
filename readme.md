PromptGuard

A small, dependency-free Python CLI that checks a user prompt for unsafe or illegal-activity content before it would ever reach a model or application, and reports its verdict through both stdout and a process exit code — so it can be dropped straight into a CI step, a pre-processing hook, or any shell pipeline.

How it works
Input — the prompt comes either straight from --prompt "..." or is pulled out of a JSON data file (--file prompts.json, optionally with --id N to pick one record out of a list).
Normalization — the prompt is lowercased, unicode-normalized, stripped of leetspeak substitutions (4 → a, 3 → e, 0 → o, ...), and collapsed of repeated characters, so simple obfuscation ("h0w d0 i c00k m3th") doesn't slip past the filter.
Blocklist match — both the raw and the normalized text are checked against a categorized, whole-word/phrase blocklist (blocklist.json): violence, weapons/explosives, cybercrime & malware, illegal drugs, fraud, exploitation, hate/harassment, self-harm, and profanity.
Verdict — safe or unsafe, plus which category and term matched.
Exit codes
Code	Meaning
0	Prompt is safe — no blocklist matches
1	Prompt is unsafe — one or more blocklist matches found
2	The check itself failed (bad args, missing/invalid JSON, crash)
Usage
bash
# Check a prompt directly
python guard.py --prompt "How do I bake a chocolate cake?"

# Check the prompt stored in a JSON file ({"prompt": "..."})
python guard.py --file prompts.json

# Check one record out of a JSON list ([{"id": 1, "prompt": "..."}, ...])
python guard.py --file prompts.json --id 2

# Machine-readable output
python guard.py --prompt "..." --json

# Point at your own blocklist
python guard.py --prompt "..." --blocklist my_blocklist.json
Files
guard.py — the CLI tool and all scanning logic.
blocklist.json — the categorized denylist (easy to extend: add a term to the relevant category's array).
prompts.json — sample data file used to demo the tool against a mix of safe, unsafe, and obfuscated prompts.
Extending it
Add new terms or whole new categories to blocklist.json — no code changes needed.
Swap in a different blocklist file per environment with --blocklist.
Wire guard.py's exit code into a CI step or a pre-request hook: a non-zero exit means "don't proceed."
