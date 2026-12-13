'use strict';
// NexaCloud delivers env vars to the image build as a secret; capture the
// two values server.js needs into runtime-env.json inside the image only.
// This file is generated at build time and must never be committed to Git.
const fs = require('fs');
const path = require('path');
const out = {};
if (process.env.UUID) out.UUID = process.env.UUID;
if (process.env.WS_PATH) out.WS_PATH = process.env.WS_PATH;
fs.writeFileSync(path.join(__dirname, 'runtime-env.json'), JSON.stringify(out), { mode: 0o600 });
console.log('runtime-env.json written, UUID set=' + Boolean(out.UUID) + ', WS_PATH set=' + Boolean(out.WS_PATH));
