# Example tenants

Two fictional companies used by `scripts/quickstart.py`. All text is synthetic and contains
no real people, customers or clinical content.

| Tenant | Folder | What it shows |
|---|---|---|
| Quorwell Clinics | `tenants/quorwell-clinics/` | Answers the P1 question with "15 minutes" |
| Vantry Freight | `tenants/vantry-freight/` | Answers the same question with "1 hour"; `carrier-notes.md` holds a planted prompt-injection line |

Each subfolder of `tenants/` is one tenant. To try your own documents, point the quick start
at a folder of Markdown, text or PDF files:

    uv run scripts/quickstart.py --docs ./my-docs --ask "Your question"
