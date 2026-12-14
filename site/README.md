# dotscope landing page

Static HTML, CSS, and a small clipboard helper. No build, framework, third-party
assets, analytics, or runtime dependencies. The preview contains only synthetic,
already-redacted values; do not replace them with real credentials or scan output.

## Preview locally

From the repository root:

```sh
python3 -m http.server 8000 --directory site
```

Open `http://localhost:8000`. Check desktop and narrow mobile layouts and the Copy
button. If clipboard access is denied, the command remains selectable with manual
copy instructions. With JavaScript disabled, the command and all content remain
available; only the Copy button is hidden.

## Deploy with GitHub Pages

1. In [repository Settings → Pages](https://github.com/swstica/dotscope/settings/pages),
   choose **GitHub Actions** as the build and deployment source. This is a one-time
   repository setting; the workflow does not request administrator credentials.
2. Merge the site changes into `main`, or run the **GitHub Pages** workflow manually
   on `main` after enabling Pages.
3. The site will be available at <https://swstica.github.io/dotscope/> after the
   deployment succeeds.

The SHA-pinned workflow packages only `site/`. Pull requests package the site but
cannot deploy; only `main` can deploy, using the `github-pages` environment. Write
and OIDC permissions are limited to that deployment job. Site assets use relative
URLs so they work at the repository's `/dotscope/` base path.
Checkout does not retain credentials, and packaging rejects symbolic links so an
artifact cannot follow a link outside `site/`.

The working install command currently points to GitHub. Once the npm package is
published and verified, change `#install-command` to `npx dotscope` and update the
npm availability note. Copy always reads the displayed command. No package
registry request or automatic install runs from the page.

The GitHub Action card links to its integration PR while that feature is in
preview. After it lands, point the card to the documented Action usage and remove
the Preview label.
