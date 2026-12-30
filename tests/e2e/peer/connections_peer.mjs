// Node.js peer of the connection scenarios (tests/e2e/connections.py), on
// the `http2` module, which has the `ALTSVC` (RFC 7838) and `ORIGIN`
// (RFC 8336) frames of nghttp2.
//
// - `server <port> <name> <alternative> <origin>...`: answers like
//   `whitetext-e2e connections-server` (crates/whitetext-e2e/src/
//   connections.rs) and sends the same frames;
// - `client <url>`: sends `GET <url>`, prints the body, the Origin Set of the
//   connection in a line each, and the `ALTSVC` frames that came.

import { readFileSync } from "node:fs";
import http2 from "node:http2";

const pki = (name) => readFileSync(`/pki/${name}`);

function server(port, name, alternative, ...origins) {
  const options = { cert: pki("server.crt"), key: pki("server.key"), allowHTTP1: true };
  if (origins.length > 0) {
    options.origins = origins.filter((origin) => origin !== "-");
  }
  const listener = http2.createSecureServer(options, (request, response) => {
    const { stream } = request;
    if (stream && alternative !== "-") {
      stream.session.altsvc(`h2="${alternative}"; ma=60`, stream.id);
    }
    const sni = request.socket.servername || "";
    const used = request.headers["alt-used"] ?? "";
    response.end(`${name} HTTP/${request.httpVersion} sni=${sni} alt-used=${used}\n`);
  });
  listener.listen(Number(port), "0.0.0.0");
}

async function client(url) {
  const { origin, pathname } = new URL(url);
  const session = http2.connect(origin, { ca: pki("ca.crt") });
  const services = [];
  session.on("altsvc", (service, advertiser, id) => {
    services.push(`altsvc ${service} ${advertiser || `on stream ${id}`}\n`);
  });
  const stream = session.request({ ":path": pathname });
  stream.setEncoding("utf8");
  let body = "";
  for await (const chunk of stream) {
    body += chunk;
  }
  const origins = (session.originSet ?? []).map((listed) => `origin ${listed}\n`);
  process.stdout.write(body + origins.sort().join("") + services.join(""));
  session.close();
}

const [command, ...args] = process.argv.slice(2);
if (command === "server") {
  server(...args);
} else {
  await client(...args);
}
