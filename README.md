# Listing Guard

A free, private helper from **Accidental Competence Studios** that spots common scam signs in a rental listing, an email, or a landlord's text.

Paste the message. Press one button. Get a plain risk level and a list of what it found, with the exact line it came from.

- No account.
- No payment.
- No server.
- No network calls. The page runs fully in your browser.
- It is a helper, not legal advice, and it cannot prove a listing is safe or a scam.

---

## Run it on your computer

You need [Node.js](https://nodejs.org/) 22.22 or newer (24.15 or newer is recommended). Node is only used to build the files and run the tests. The finished page is plain HTML, CSS, and JavaScript.

Open a terminal in this folder, then run:

```bash
npm install
npm run dev
```

Open **http://localhost:4173** in your browser. Press `Ctrl+C` in the terminal to stop it.

| Command | What it does |
| --- | --- |
| `npm run dev` | Builds the site, then starts a local web server at `http://localhost:4173`. |
| `npm run build` | Checks the rule file and writes the publishable site into `dist/`. |
| `npm test` | Builds the site, then tests the rule engine and the page. |
| `npm start` | Same as `npm run dev`. |

If port 4173 is busy, use another port: `PORT=8080 npm run dev`.

You can open `dist/index.html` directly too, but a local server is the safer way to test it.

---

## How the result works

Each rule in `src/rules.json` has a **weight**. Listing Guard adds the weights of the rules that match, up to 100.

| Score | Risk level | What it means |
| --- | --- | --- |
| 0 to 11 | **Low risk** | Few or no common scam signs showed up. Still not a guarantee. |
| 12 to 39 | **Caution** | Some signs need a closer look. Do not send money until you check them. |
| 40 to 100 | **High risk** | Strong scam signs are present. Do not send money. |

A rule fires at most once, even if the same sign appears many times. The score and the risk levels are set under `scoring` in `src/rules.json`. You can change the weights and the cut-off points there.

---

## Change the rule list

All scam signs, patterns, and weights live in **`src/rules.json`**. They are not buried in the page code.

Open that file in any text editor. Each rule looks like this:

```json
{
  "id": "cash-only",
  "title": "Cash only, no receipt",
  "category": "Money",
  "weight": 16,
  "patterns": ["\\bcash only\\b", "\\bno receipts?\\b"],
  "reason": "Cash is hard to trace and leaves you with no proof of payment.",
  "tip": "Ask for a receipt and a written lease before you hand over any money."
}
```

What the fields mean:

- **`id`**: a short name in lowercase letters and hyphens. It must be unique.
- **`title`**: the heading shown on the finding card.
- **`category`**: a short group such as Money, Pressure, Identity, Contact, Links, or The offer.
- **`weight`**: how much this sign raises the score. Use `0` to turn a rule off. The highest useful weight is 100.
- **`patterns`**: a list of text patterns. Each one is a regular expression and is not case-sensitive. Plain words work as patterns. `\b` means "word boundary", `?` makes the letter before it optional, and `|` means "or".
- **`reason`**: one sentence in plain words that explains why the sign matters.
- **`tip`**: one short, safer step the person can take.

To add a rule:

1. Copy a rule block that has `patterns`.
2. Paste it at the end of the `rules` list. Put a comma after the `}` of the rule before it.
3. Change the `id`, `title`, `weight`, `patterns`, `reason`, and `tip`.
4. Run `npm test`. The build checks the JSON and every pattern. If something is wrong, it tells you which rule to fix.
5. Run `npm run build`, then `npm run dev` and try your new rule on a sample.

The short **samples** are in `src/samples.js`. Text, colors, spacing, and layout are in `src/index.html`, `src/app.js`, and `src/styles.css`.

A few rules use a **`kind`** instead of plain patterns, because they need to look at the whole message:

- `email-only`: checks for an email address and no phone number. It also uses the direct patterns such as "email only" and "no calls".
- `email-domain`: checks the part after `@` against a list of free email providers.
- `link-check`: flags web links that are not in `allowedDomains`. Add trusted listing sites to that list.
- `name-check`: compares names found in the greeting, the introduction, and the sign-off. It flags two different names or spellings.

Leave those `kind` rules alone unless you are comfortable editing regular expressions. You can still change their `weight`, `title`, `reason`, `tip`, or turn one off with `"weight": 0`.

> **Note for the site:** the page loads `dist/rules.js`, not `src/rules.json` directly. Always run `npm run build` after changing the rule file, or simply restart `npm run dev`. Do not edit `dist/rules.js` by hand.

---

## Put it on Cloudflare Pages

`main` is the released branch. `develop` is the working branch. Cloudflare Pages should deploy from `main`.

### Option A: Connect the GitHub repo (best for automatic updates)

1. Sign in to the Cloudflare dashboard.
2. Go to **Workers & Pages**, choose **Create**, then **Pages**, then **Connect to Git**.
3. Pick the **`jguysick/listing-guard`** repository.
4. Set the production branch to **`main`**.
5. Use these build settings:
   - **Framework preset:** None
   - **Build command:** `npm run build`
   - **Build output directory:** `dist`
   - **Environment variables:** none needed for the build. If the Pages project defaults to an older Node version, set `NODE_VERSION` to `22.22.2` or newer. The build itself does not use any packages.
6. Choose **Save and Deploy**.

Cloudflare gives you a free `*.pages.dev` address. After that, every push or merge to `main` publishes a new version.

### Option B: Upload the built folder by hand

1. Run `npm run build` on your computer.
2. In Cloudflare, go to **Workers & Pages**, choose **Create**, then **Pages**, then **Direct Upload**.
3. Upload the contents of the **`dist`** folder.
4. Choose **Deploy**.

Repeat the build and upload after each change. Do not upload the whole project folder, and do not upload `node_modules`.

### Add your own web address

In the Pages project, open **Custom domains** and follow the steps to connect a domain or subdomain you own. No settings in this app need to change.

### Working on a change

1. Make and test the change on the **`develop`** branch.
2. Open a pull request from `develop` into `main`.
3. Merge the pull request. Cloudflare Pages deploys `main`.

---

## What is in this folder

```text
listing-guard/
├── src/
│   ├── index.html      Page structure and wording
│   ├── styles.css      Mobile-first look and layout
│   ├── engine.js       Rule engine: matching, scoring, validation
│   ├── app.js          Page behavior: buttons, results, samples
│   ├── samples.js      The three short sample messages
│   └── rules.json      Editable scam signs, patterns, and weights
├── scripts/
│   ├── build.mjs       Checks the rules and builds dist/
│   └── serve.mjs       Tiny local web server (no dependencies)
├── tests/
│   ├── engine.test.cjs Rule engine tests
│   └── page.test.cjs   Page tests using jsdom
├── dist/               Build output. This is what you publish. Not committed.
├── package.json        Commands and the one test dependency
└── README.md
```

---

## Tests

Run:

```bash
npm test
```

The test suite builds the site, then checks:

- The rule file is valid and includes the expected scam signs.
- A clean listing scores **Low risk** with no findings.
- A classic wire-transfer scam scores **High risk** with every finding tied to a real line in the message.
- Phone-code requests, free email plus email-only contact, non-listing links, and mismatched or misspelled names are caught.
- Changing or disabling a weight in the rule file changes the result.
- The built page loads local files only, makes no network calls, shows the "What this does not tell you" line, and shows the right result after a sample is loaded and the button is pressed.

The page test uses [jsdom](https://github.com/jsdom/jsdom), so it does not download a browser. It tests behavior and structure, not visual appearance. Open the page in a real browser to check the look.

---

## Privacy and limits

- The page has a Content Security Policy that blocks all outbound connections (`connect-src 'none'`).
- It loads no fonts, images, scripts, or analytics from another site.
- The rules are compiled into `dist/rules.js` at build time, so the page does not fetch them.
- Nothing you paste is stored or sent. Close the tab and it is gone.
- Listing Guard only checks the words you paste against the rule list. It does not check the owner, the property records, the listing site, or whether the home exists.
- A low score is not proof of a safe listing. A high score is not proof of a crime. Use it as a reason to slow down and check further.
- Listing Guard is not legal advice. For legal help, contact a local tenant-rights group or a lawyer.

---

Built by Accidental Competence Studios. Plain tools, made carefully.
