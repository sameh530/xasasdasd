# Haven Hub

Haven Hub is a React + TypeScript Roblox script library with an Express API, Discord OAuth/OIDC authentication, administrative controls, key management, player sessions, and Haven Shield delivery.

## Requirements

- Node.js 22.12 or newer
- npm 10 or newer
- MongoDB for persistent production storage

## Local development

1. Copy `.env.example` to `.env` and configure the required values.
2. Install dependencies with `npm install`.
3. Start the application with `npm run dev`.
4. Open the local URL printed by the server.

## Production configuration

Set `SESSION_SECRET` to a cryptographically random value of at least 32 bytes. Configure `MONGODB_URI`, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, and `ADMIN_DISCORD_IDS`. The Render blueprint requires MongoDB (`REQUIRE_MONGODB=true`) so a database outage cannot silently switch the production site to ephemeral local JSON storage.

Never commit `.env` or production credentials. The supplied Haven Hub logo is stored at `haven-logo.webp`.

## Validation

Run `npm run build` and `npm run lint` before deployment. Run the automated tests with `npm test`.

## Security notes

Haven Shield adds layered friction and authorization checks, but client-delivered Lua must be decrypted to execute. It cannot be made impossible to extract on a hostile client. Keep authorization decisions and sensitive business logic on trusted servers wherever possible.


## Flat test package
All project source files and assets are placed directly in this project root for simplified review. Local imports, asset paths, and test scripts were adjusted for the flat layout. Runtime-generated data is not included.
