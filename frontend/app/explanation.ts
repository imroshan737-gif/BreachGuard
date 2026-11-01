export type Explanation = { title: string; simple: string; risk: string };

const HEADERS: Record<string, Explanation> = {
  "content-security-policy": {
    title: "Missing Content-Security-Policy",
    simple:
      "Your site has no rule telling the browser which scripts are allowed to run on your pages.",
    risk: "If an attacker sneaks a harmful script into your page, the browser will run it without question.",
  },
  "x-content-type-options": {
    title: "Missing X-Content-Type-Options",
    simple:
      "Your site doesn't tell the browser to trust the file types it sends. The browser may guess, and guess wrong.",
    risk: "A harmless-looking file could be treated as a script and run.",
  },
  "referrer-policy": {
    title: "Missing Referrer-Policy",
    simple:
      "When someone clicks a link on your site, the browser may tell the next site exactly which page they came from.",
    risk: "Private details in your page addresses (like IDs or tokens) could leak to other websites.",
  },
  "x-frame-options": {
    title: "Missing clickjacking protection",
    simple:
      "Other websites are allowed to show your site inside an invisible frame.",
    risk: "An attacker can trick visitors into clicking buttons on your site without realising it.",
  },
  "strict-transport-security": {
    title: "Missing HSTS",
    simple:
      "Your site doesn't force browsers to always use the secure (https) version.",
    risk: "On public Wi-Fi, someone could force a visitor onto the insecure version and read what they send.",
  },
};

const COOKIE_FLAGS: Record<string, Explanation> = {
  secure: {
    title: "Cookie missing the Secure flag",
    simple:
      "A cookie is a small note your site saves in the visitor's browser. Without this flag, it can travel over unprotected connections.",
    risk: "Someone on the same network could read the cookie, and if it's a login cookie, take over the account.",
  },
  httponly: {
    title: "Cookie missing the HttpOnly flag",
    simple:
      "The cookie can be read by JavaScript running on the page. Some cookies (such as certain anti-forgery tokens) are meant to be readable, so check what this one is for.",
    risk: "If an attacker gets a script onto your page, they can steal a login cookie.",
  },
  samesite: {
    title: "Cookie missing the SameSite flag",
    simple:
      "The cookie gets sent even when a request comes from a different website.",
    risk: "Another site could trigger actions on your site as the logged-in visitor (this is called CSRF).",
  },
};

const FILES: Record<string, Explanation> = {
  env: {
    title: "Exposed .env file",
    simple:
      "A private settings file, which usually holds passwords and secret keys, can be downloaded by anyone.",
    risk: "Attackers search for exactly this file. Anything inside should be treated as stolen.",
  },
  git: {
    title: "Exposed .git folder",
    simple:
      "The hidden history folder of your code is publicly visible.",
    risk: "Attackers can rebuild your source code and dig out old passwords from past versions.",
  },
  backup: {
    title: "Exposed database backup",
    simple: "A copy of your database sits on your website where anyone can download it.",
    risk: "It may hold every user's private data.",
  },
};

const OTHER: Record<string, Explanation> = {
  secret: {
    title: "Secret key in your website code",
    simple:
      "A private key was written directly into the code that every visitor downloads.",
    risk: "Anyone can open the page source, copy the key and use your account or services.",
  },
  service: {
    title: "Supabase master key exposed",
    simple:
      "The all-powerful database key is inside your public website code.",
    risk: "It skips all your access rules, so anyone could read, change or delete your whole database.",
  },
  anon: {
    title: "Supabase project detected",
    simple:
      "Your site uses Supabase, and its public key is visible. That's normal and expected.",
    risk: "It's only safe if Row Level Security is turned on for every table. Otherwise anyone can read your data.",
  },
  sourcemap: {
    title: "Source map is public",
    simple:
      "A file that reveals your original, readable source code is available to everyone.",
    risk: "It makes it much easier for attackers to study your app and hunt for weak spots.",
  },
  table: {
    title: "Database table readable without login",
    simple: "Anyone, even a stranger who isn't logged in, can read rows from one of your database tables.",
    risk: "If that table holds private information, it's already exposed. If it's meant to be public, this is fine.",
  },
  fallback: {
    title: "Security issue",
    simple: "The scanner found something that could weaken your site's security.",
    risk: "Open this finding to see the evidence and the recommended fix.",
  },
};

export function explain(id: string): Explanation {
  if (id.startsWith("HDR-")) return HEADERS[id.slice(4)] ?? OTHER.fallback;
  if (id.startsWith("CKE-")) {
    const flag = id.slice(id.lastIndexOf("-") + 1);
    return COOKIE_FLAGS[flag] ?? OTHER.fallback;
  }
  if (id.startsWith("EXP-.env")) return FILES.env;
  if (id.startsWith("EXP-.git")) return FILES.git;
  if (id.startsWith("EXP-backup")) return FILES.backup;
  if (id.startsWith("JS-SUPABASE-SERVICE")) return OTHER.service;
  if (id.startsWith("JS-SUPABASE-ANON")) return OTHER.anon;
  if (id.startsWith("JS-SECRET")) return OTHER.secret;
  if (id.startsWith("JS-SOURCEMAP")) return OTHER.sourcemap;
  if (id.startsWith("SBP-")) return OTHER.table;
  return OTHER.fallback;
}