# AGENTS.md — agent conventions for this repository

Guidance for agents. The protocol is `docs/Protocol.md`.

## Implementation style: ponytail (default)

Use **ponytail** (full) on every code task:

- YAGNI: do not build what the task and the docs do not ask for.
- Reuse what is already in the repo before inventing.
- Stdlib and already-installed dependencies before a new dependency.
- A short diff in the right place. Bugs get a root-cause fix.
- Mark a conscious shortcut with a `# ponytail: …` comment when it has a known ceiling.
- Do not cut corners on trust-boundary validation, data loss, or security.

Turn this off only if the user says "stop ponytail" or "normal mode".

## Git: one commit per theme

Right after a task, each coherent edit (one subject) becomes **one** commit, with a clear prose message, so the history stays useful later. Do not bundle unrelated themes in a single commit.

## Ask before implementing

Before coding, or when you hit a contradiction, an ambiguity, or a "better idea":

1. **Ask** the user about anything that is not decided.
2. Do not assume scope past what was agreed in this conversation or in the docs.
3. Suggestions are welcome, as a question, not as a silent implementation.

## Django migrations

- **Never** hand-edit, create, or delete files under `*/migrations/`.
- Change **models** (and application code) only.
- Always generate migrations with:

```sh
python manage.py makemigrations
```

- Commit the file Django generates. Run `migrate` in the dev or deploy environment.

## Tests

Tautological tests are considered dangerous.

## Development environment

If the services a task needs are not already running, **do not start them**. Skip the work that depends on them (tests, `migrate`, and anything else that needs those processes), say so, and ask the user to start the environment if you should continue.
