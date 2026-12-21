import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const HOP = ["connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade"];
const SPOOFABLE = ["forwarded", "x-real-ip"];
const HEALTH_PATH = "/login";

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function publicPort() {
  const raw = process.env.PORT ?? "3000";
  const port = Number(raw);
  if (!/^[0-9]{1,5}$/.test(raw) || port < 1 || port > 65535) {
    fail("PORT must be a number between 1 and 65535");
  }
  return port;
}

function tlsFiles() {
  const cert = process.env.TLS_CERT_FILE ?? "";
  const key = process.env.TLS_KEY_FILE ?? "";
  if ((cert === "") !== (key === "")) {
    fail("TLS_CERT_FILE and TLS_KEY_FILE must be set together");
  }
  return cert === "" ? null : { cert, key };
}

function entry() {
  const found = [path.join(here, "server.js"), path.join(here, ".next", "standalone", "server.js")].find(
    (file) => existsSync(file),
  );
  if (!found) {
    fail("standalone build not found, run next build first");
  }
  return found;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => resolve(typeof address === "object" && address ? address.port : 0));
    });
  });
}

async function startNext(port, host) {
  process.env.NODE_ENV = "production";
  process.env.PORT = String(port);
  process.env.HOSTNAME = host;
  await import(pathToFileURL(entry()).href);
}

function forward(inner, outer) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 256 });
  return (request, response) => {
    const headers = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (!HOP.includes(name) && !SPOOFABLE.includes(name) && !name.startsWith("x-forwarded-")) {
        headers[name] = value;
      }
    }
    headers["x-forwarded-proto"] = "https";
    headers["x-forwarded-host"] = request.headers.host ?? "";
    headers["x-forwarded-port"] = String(outer);
    headers["x-forwarded-for"] = request.socket.remoteAddress ?? "";
    const upstream = http.request(
      { agent, host: "127.0.0.1", port: inner, method: request.method, path: request.url, headers },
      (answer) => {
        const out = { ...answer.headers };
        for (const name of HOP) {
          delete out[name];
        }
        out["strict-transport-security"] = "max-age=31536000";
        response.writeHead(answer.statusCode ?? 502, out);
        answer.pipe(response);
      },
    );
    upstream.on("error", () => {
      if (response.headersSent) {
        response.destroy();
        return;
      }
      response.writeHead(502, {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      });
      response.end(JSON.stringify({ error: "bad_gateway", code: "PANEL_UNAVAILABLE", request_id: "" }));
    });
    response.on("close", () => {
      if (!response.writableFinished) {
        upstream.destroy();
      }
    });
    request.pipe(upstream);
  };
}

async function serve() {
  const port = publicPort();
  const files = tlsFiles();
  if (files === null) {
    await startNext(port, "0.0.0.0");
    return;
  }
  const inner = await freePort();
  await startNext(inner, "127.0.0.1");
  const server = https.createServer(
    { cert: readFileSync(files.cert), key: readFileSync(files.key), minVersion: "TLSv1.3" },
    forward(inner, port),
  );
  server.on("error", (error) => fail(`TLS listener could not start: ${error.code ?? "unknown error"}`));
  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(`panel listening on https://0.0.0.0:${port} (TLS 1.3)\n`);
  });
  for (const signal of ["SIGTERM", "SIGINT"]) {
    process.on(signal, () => server.close());
  }
}

function healthcheck() {
  const port = publicPort();
  const secure = tlsFiles() !== null;
  const options = { host: "127.0.0.1", port, path: HEALTH_PATH, method: "GET", timeout: 3000 };
  const request = secure
    ? https.request({ ...options, minVersion: "TLSv1.3", checkServerIdentity: () => undefined })
    : http.request(options);
  request.on("response", (answer) => {
    answer.resume();
    process.exit(answer.statusCode === 200 ? 0 : 1);
  });
  request.on("timeout", () => request.destroy(new Error("timeout")));
  request.on("error", () => process.exit(1));
  request.end();
}

const command = process.argv[2] ?? "serve";
if (command === "serve") {
  await serve();
} else if (command === "healthcheck") {
  healthcheck();
} else {
  fail("usage: node server.mjs [serve|healthcheck]");
}
