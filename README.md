<img src="logo.svg" alt="" width="80">

# JKSGen

A small web page that creates an Android signing keystore (`.jks`) and its Base64 text, for example for GitHub Actions secrets.

The key is made in your own browser with [Web Crypto](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API). The page has no server, stores nothing and loads nothing from other sites. Its content security policy makes the browser block every connection from it. Once it has loaded, it also works in airplane mode.

## What it makes

- An RSA 4096 key with a self-signed SHA-256 certificate
- A PKCS #12 file encrypted with AES-256. `keytool` has used this format for `.jks` files since Java 9.
- One password for both the keystore and the key, with the same rules as `keytool`: at least 6 characters, ASCII only

## Use it in GitHub Actions

Add three repository secrets: `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD` and `KEY_ALIAS`. Then restore the file in a workflow step:

```yaml
- env:
    KEYSTORE_BASE64: ${{ secrets.KEYSTORE_BASE64 }}
  run: printf '%s' "$KEYSTORE_BASE64" | base64 -d > "$RUNNER_TEMP/release.jks"
```

Keep the `.jks` file and its password in two safe places. Nobody can recover them for you.

## Develop

There is nothing to build. Serve the folder and open it:

```bash
python3 -m http.server 8000
```

The tests need Node.js 22, a JDK and OpenSSL. They read the created files with `keytool`, `openssl` and `jarsigner`:

```bash
npm test
```

## Deploy

Every push to `main` runs [`build-deploy.yml`](.github/workflows/build-deploy.yml):

1. Run the tests.
2. Build a `linux/arm64` nginx image and push it to `ghcr.io/ikanasinn/jksgen-application`, tagged `latest` and the short commit SHA.
3. Point the Dokploy application at that exact image and deploy it. To roll back, re-run an older workflow run.

| Setting (Settings > Secrets and variables > Actions) | Kind | Purpose |
|---|---|---|
| `DOKPLOY_URL` | variable | Address of Dokploy, such as `https://dokploy.example.com` |
| `DOKPLOY_APPLICATION_ID` | variable | The Dokploy application to deploy |
| `DOKPLOY_API_KEY` | secret | Dokploy API key |
| `GHCR_USER` and `GHCR_TOKEN` | secrets, optional | Registry login for Dokploy. Without them the GHCR package must be public. |

In Dokploy, set the container port to **80** and turn on HTTPS for the domain. Browsers only allow Web Crypto over HTTPS.

To try the image on your computer:

```bash
docker build -t jksgen .
docker run --rm -p 8080:80 jksgen   # http://localhost:8080
```
