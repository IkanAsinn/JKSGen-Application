<img src="logo.svg" alt="" width="80">

# JKSGen

A small web page that creates an Android signing keystore (`.jks`) and its Base64 text, for example for GitHub Actions secrets.

The key is made in your own browser with [Web Crypto](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API). The page has no server, stores nothing and loads nothing from other sites. Its content security policy makes the browser block every connection from it. Once it has loaded, it also works in airplane mode.

## What it makes

- An RSA 4096 key with a self-signed SHA-256 certificate
- A PKCS #12 file encrypted with AES-256. `keytool` has used this format for `.jks` files since Java 9.
- One password for both the keystore and the key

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

## Publish

In Settings > Pages, choose "Deploy from a branch", then the `main` branch and the `/ (root)` folder.
