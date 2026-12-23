# UDID.js

express.js server that fetches your iDevice's UDID via Apple's configuration & CMS service.

## Setup

use node.js 22.12+ or 24+, npm, and openssl with CMS support

```sh
cd src
npm ci
npm test
export PUBLIC_URL="https://yourdomain.com"
export DEVICE_CA_FILE="/absolute/path/to/device-issuers.pem"
npm start
```

The server runs on port 5555 by default.

DEVICE_CA_FILE must point to a PEM file containing trusted Apple device certificates. Only use certificates obtained and verified from a trusted source/seller. NEVER trust certificates supplied by the device.

## Flow

Fetcher checks certificate dates but doesn't check if it's revoked or not. Also important to note that these tests use locally generated & managed certificates. Validate the actual issuer before deploying.

See [Apple's profile service guide](https://developer.apple.com/library/archive/documentation/NetworkingInternet/Conceptual/iPhoneOTAConfiguration/profile-service/profile-service.html).
