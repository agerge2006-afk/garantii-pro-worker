const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...CORS_HEADERS },
  });
}

function parseStripeSignature(sigHeader) {
  if (!sigHeader) return null;
  let timestamp = null;
  const signatures = [];

  for (const part of sigHeader.split(',')) {
    const eqIndex = part.indexOf('=');
    if (eqIndex === -1) continue;
    const k = part.slice(0, eqIndex).trim();
    const v = part.slice(eqIndex + 1).trim();
    if (k === 't') timestamp = v;
    if (k === 'v1' && v) signatures.push(v);
  }

  return timestamp && signatures.length ? { timestamp, signatures } : null;
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyStripeSignature(rawBody, sigHeader, secret, toleranceSec = 300) {
  const parsed = parseStripeSignature(sigHeader);
  if (!parsed || !secret) return false;

  const tsNum = Number(parsed.timestamp);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > toleranceSec) {
    return false;
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const macBuffer = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(`${parsed.timestamp}.${rawBody}`)
  );

  const expectedHex = Array.from(new Uint8Array(macBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return parsed.signatures.some((sig) => timingSafeEqualHex(sig.toLowerCase(), expectedHex));
}

async function createCheckoutSession(env, ref, returnBaseUrl) {
  if (!env.STRIPE_SECRET_KEY) {
    throw new Error('Missing STRIPE_SECRET_KEY');
  }

  const separator = returnBaseUrl.includes('?') ? '&' : '?';
  const successUrl = `${returnBaseUrl}${separator}paid_ref=${encodeURIComponent(ref)}`;
  const cancelUrl = `${returnBaseUrl}${separator}canceled=1`;

  const form = new URLSearchParams({
    mode: 'payment',
    client_reference_id: ref,
    success_url: successUrl,
    cancel_url: cancelUrl,
    'line_items[0][price_data][currency]': 'ron',
    'line_items[0][price_data][unit_amount]': '1999',
    'line_items[0][price_data][product_data][name]': 'Garanții & Alerte PRO',
    'line_items[0][quantity]': '1',
  });

  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form.toString(),
  });

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || `Stripe error ${res.status}`);
  }

  return data.url;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/') {
      return jsonResponse({
        ok: true,
        service: 'garantii-pro-worker',
        routes: ['/create-checkout', '/webhook/stripe', '/check-pro'],
      });
    }

    if (request.method === 'POST' && url.pathname === '/create-checkout') {
      try {
        const body = await request.json();
        const ref = String(body?.ref || '').trim();
        const returnUrl = String(body?.returnUrl || 'https://garantii-site.agerge2006.workers.dev/').trim();

        if (!ref) {
          return jsonResponse({ error: 'Missing ref' }, 400);
        }

        const checkoutUrl = await createCheckoutSession(env, ref, returnUrl);
        return jsonResponse({ url: checkoutUrl });
      } catch (err) {
        return jsonResponse({ error: err.message || 'Internal error' }, 500);
      }
    }

    if (request.method === 'POST' && url.pathname === '/webhook/stripe') {
      const rawBody = await request.text();
      const sigHeader = request.headers.get('Stripe-Signature');

      const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
      if (!valid) {
        return new Response('Invalid signature', { status: 400 });
      }

      let event;
      try {
        event = JSON.parse(rawBody);
      } catch {
        return new Response('Invalid JSON', { status: 400 });
      }

      if (event.type === 'checkout.session.completed') {
        const session = event.data?.object || {};
        const ref = session.client_reference_id;

        if (ref && env.PRO_SESSIONS) {
          await env.PRO_SESSIONS.put(`ref:${ref}`, 'paid', {
            expirationTtl: 60 * 60 * 24 * 365,
          });
        }
      }

      return jsonResponse({ received: true });
    }

    if (request.method === 'GET' && url.pathname === '/check-pro') {
      const ref = (url.searchParams.get('ref') || '').trim();
      if (!ref || !env.PRO_SESSIONS) {
        return jsonResponse({ active: false });
      }

      const status = await env.PRO_SESSIONS.get(`ref:${ref}`);
      return jsonResponse({ active: status === 'paid' });
    }

    return new Response('Not found', { status: 404 });
  },
};
