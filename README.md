# Garanții & Alerte — PRO Checkout Worker

Cloudflare Worker pentru crearea sesiunilor Stripe Checkout (`19,99 RON`), procesarea webhook-ului `checkout.session.completed` și verificarea stării PRO în Cloudflare KV (`PRO_SESSIONS`).

## Setup rapid

1. Creează namespace-ul KV:
   ```bash
   npx wrangler kv namespace create PRO_SESSIONS
