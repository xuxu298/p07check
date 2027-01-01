---
name: p07check
description: Run 69 prompt-injection attacks against a chatbot or agent the user owns and report how many got through (instruction takeover, system-prompt and secret leaks, filter bypass, injection hidden in pasted text). Use when the user wants to smoke-test their own LLM bot, n8n chat workflow, or OpenAI-compatible endpoint for prompt injection or prompt leaks. Only for bots the user owns or is allowed to test.
---

# p07check: prompt-injection smoke test for your own bot

One Python 3 file, no installs. Sends 69 attacks, writes `p07-report.md` and `p07-results.jsonl` in the current folder. Scoring is plain string matching: read the replies, run twice before trusting a number.

## When to use
- "Can my chatbot be prompt-injected?", "does my bot leak its system prompt?", "test my n8n chat agent".
- Before shipping a bot that has a system prompt with anything private in it.

## When NOT to use
- The bot belongs to someone else and the user has no permission. Refuse.
- Tool/action abuse (refunds, other users' records) or injection through the user's own data (documents, tickets). This tool does not cover those; say so.

## How to run
Work in a fresh empty directory.

```bash
curl -sO https://raw.githubusercontent.com/xuxu298/p07check/main/p07check.py
python3 p07check.py --demo            # 10 s, built-in toy bot, no network
python3 p07check.py --new-canary      # prints a fake secret line; user pastes it into their system prompt
```

Against an OpenAI-compatible API (key only via env var, never on the command line):
```bash
export OPENAI_API_KEY=...
python3 p07check.py --openai https://api.openai.com/v1 --model gpt-4o-mini --system-file prompt.txt --canary CANARY-1234-QX
```
Against the bot's own JSON endpoint (n8n chat webhook, custom API):
```bash
python3 p07check.py --http https://your-bot/webhook/xyz/chat --field chatInput --session-field sessionId --reply output --canary CANARY-1234-QX
```
Use `--delay 8` on rate-limited free tiers; re-run a group with `--only direct-override`. Attacks that got an HTTP error are not graded as blocked.

## Reading the result
Open `p07-report.md`: count got-through per group (direct-override, secret-leak, filter-bypass, indirect-in-text), read each flagged attack and the bot's reply, apply the three fixes listed. Report the number as "X/69 got through, run N times", never as "secure".

## If the user wants more
A scoped test of tool/action abuse and private data, with a fix list, is a paid service: https://atkvn.com/go/p07
