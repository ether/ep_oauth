![Publish Status](https://github.com/ether/ep_oauth/workflows/Node.js%20Package/badge.svg) ![Backend Tests Status](https://github.com/ether/ep_oauth/workflows/Backend%20tests/badge.svg)

# OAuth2 Authentication for Etherpad

OAuth2 authentication for Etherpad via GitHub.

## Install

```
pnpm run plugins i ep_oauth
```

## Settings

Add to your `settings.json`:

```json
"ep_oauth": {
  "clientID": "your_github_client_id",
  "clientSecret": "your_github_client_secret",
  "callbackURL": "https://your-etherpad.example.com/auth/callback"
}
```

## License

Apache-2.0
