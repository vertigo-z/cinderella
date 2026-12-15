import { SMTPServer } from "smtp-server";
import nodemailer from "nodemailer";
import fs from "fs";
import dns from "dns";
import { spf } from "mailauth/lib/spf/index.js";
import crypto from "crypto";

const TLS_CERT = '/srv/www/mail/tls/fullchain.pem';
const TLS_KEY = '/srv/www/mail/tls/privkey.pem';
const NEXT_HOP = process.env.NEXT_HOP || "10.0.1.1:10025";
const LISTEN_PORT = process.env.LISTEN_PORT || "25";
const LISTEN_HOST = process.env.LISTEN_HOST || "0.0.0.0";
const HOSTNAME = process.env.HOSTNAME || "localhost";

let blacklist = [];
let whitelist = [];

function loadBlacklist(bl) {
  if (!bl) return;
  blacklist = bl.split(",").map(d => d.trim().toLowerCase());
}

function loadWhitelist(wl) {
  if (!wl) return;
  whitelist = wl.split(",").map(d => d.trim().toLowerCase());
}

const [nextHost, nextPort] = NEXT_HOP.split(":");
const transporter = nodemailer.createTransport({
  host: nextHost,
  port: nextPort,
  secure: false,
  tls: { rejectUnauthorized: false },
});

const ipLastSeen = new Map();

process.on("uncaughtException", (err) => {
  console.error(`UNCAUGHT: ${err.message}`);
});

process.on("unhandledRejection", (reason) => {
  console.error(`UNHANDLED REJECTION: ${reason}`);
});

const server = new SMTPServer({
  name: HOSTNAME,
  secure: false,
  authOptional: true,
  maxClients: 25,
  socketTimeout: 30000,
  maxSize: 50 * 1024 * 1024,
  cert: fs.readFileSync(TLS_CERT),
  key: fs.readFileSync(TLS_KEY),
  minVersion: "TLSv1.2",
  disabledCommands: ["AUTH"],
  onData(stream, session, callback) {
    const chunks = [];
    stream.on("data", (chunk) => chunks.push(chunk));
    stream.on("end", () => {
      const raw = Buffer.concat(chunks);
      const originalIp = session.remoteAddress;
      const envelope = {
        from: session.envelope.mailFrom.address,
        to: session.envelope.rcptTo.map((r) => r.address),
      };
	  const spfHeader = session.spfResult?.header ? Buffer.from(`${session.spfResult.header}\r\n`) : Buffer.alloc(0);
      const prepended = Buffer.concat([Buffer.from(`X-Original-IP: ${originalIp}\r\n`), raw]);
      const withSpf = Buffer.concat([spfHeader, prepended]);
      const srsRecipients = [];
      const passthrough = [];
      const srsReturn = [];
      for (const addr of envelope.to) {
        if (SRS_RECIPIENTS.has(addr.toLowerCase())) srsRecipients.push(addr);
        else if (addr.split("@")[1]?.toLowerCase() === SRS_DOMAIN) srsReturn.push(addr);
        else passthrough.push(addr);
      }
      let srsReturnTo;
      if (srsReturn.length > 0) {
        try {
          srsReturnTo = srsReturn.map(reverseSrs);
        } catch (err) {
          console.error(
            `[` + new Date().toISOString() + `] ` + `SRS REVERSE FAILED: ${err.message} from=<${envelope.from}> to=<${srsReturn.join(",")}> ip=${originalIp}`
          );
          return callback(err);
        }
      }
      const sends = [];
      if (passthrough.length > 0) {
        sends.push(
          transporter
            .sendMail({
              envelope: { from: envelope.from, to: passthrough },
              raw: withSpf,
            })
            .then(() => {
              console.log(
                `[` + new Date().toISOString() + `] ` + `RELAYED from=<${envelope.from}> to=<${passthrough.join(",")}> ip=${originalIp}`
              );
            })
        );
      }
      if (srsRecipients.length > 0) sends.push(forwardSrs(envelope.from, srsRecipients, withSpf));
      if (srsReturn.length > 0) {
        sends.push(deliverSrsReturn(envelope.from, srsReturnTo, withSpf));
      }
      Promise.all(sends)
        .then(() => {
          callback();
        })
        .catch((err) => {
          console.error(
            `[` + new Date().toISOString() + `] ` + `RELAY FAILED: ${err.message} from=<${envelope.from}> to=<${envelope.to.join(",")}> ip=${originalIp}`
          );
          callback(new Error("relay failed"));
        });
    });
    stream.on("error", (err) => callback(err));
  },
  onConnect(session, callback) {
    const ip = session.remoteAddress;
    console.log(
      `[` + new Date().toISOString() + `] ` +  `CONNECTION established with ${ip}`
    );
    callback();
  },
  onSecure(socket, session, callback) {
    const ip = session.remoteAddress;
    console.log(
      `[` + new Date().toISOString() + `] ` +  `SECURE connection established with ${ip}`
    );
    callback();
  },
  onMailFrom(address, session, callback) {
    const ip = session.remoteAddress;
    const now = Date.now();
    const last = ipLastSeen.get(ip) || 0;
    if (now - last < 1000) {
      console.log(
        `[` + new Date().toISOString() + `] ` + `BLOCKED from=<${address}> reason=ratelimited ip=${ip}`
      );
      return callback(Object.assign(new Error("4.7.26 Rate limit exceeded"), { responseCode: 421 }));
    }
    ipLastSeen.set(ip, now);
    const domain = address.address.split("@")[1]?.toLowerCase();
    if (blacklist.includes(domain)){
      console.log(
        `[` + new Date().toISOString() + `] ` + `BLOCKED from=<${address}> reason=domain-blacklisted ip=${ip}`
      );
      return callback(Object.assign(new Error("5.7.1 Domain blacklisted"), { responseCode: 550 }));
    }
    const vS = spf(
      { sender: address.address, ip, 
        helo: session.hostName || "unknown", 
        mta: HOSTNAME });
    vS
      .then((result) => {
        if (result.status.result === "fail") {
          console.log(
            `[` + new Date().toISOString() + `] ` + `BLOCKED from=<${address.address}> reason=spf-fail ip=${ip}`
          );
          return callback(Object.assign(new Error("5.7.23 SPF check failed"), { responseCode: 550 }));
        }
        session.spfResult = result;
        console.log(
          `[` + new Date().toISOString() + `] ` + `SPF ${result.status.result} from=<${address.address}> ip=${ip}`
        );
        callback();
      })
      .catch((err) => {
        console.error(
          `[` + new Date().toISOString() + `] ` + `SPF ERROR: ${err.message} from=<${address.address}> ip=${ip}`
        );
        callback();
      });
  },
  onRcptTo(address, session, callback) {
    const ip = session.remoteAddress;
    const sender = session.envelope.mailFrom.address;
    const domain = address.address.split("@")[1]?.toLowerCase();
    if (!whitelist.includes(domain)) {
      console.log(
        `[` + new Date().toISOString() + `] ` + `BLOCKED from=<${sender}> to=<${address.address}> reason=unknown-rcpt-domain ip=${ip}`
      );
      return callback(Object.assign(new Error("5.7.1 Forwarding to remote hosts disabled"), { responseCode: 551 }));
    }
    callback();
  },
});

function clearIPs() {
  const cutoff = Date.now() - 60 * 1000;
  for (const [ip, ts] of ipLastSeen) {
    if (ts < cutoff) ipLastSeen.delete(ip);
  }
}

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  loadBlacklist(process.env.BANNED_DOMAINS);
  loadWhitelist(process.env.ALLOWED_DOMAINS);
  setInterval(clearIPs, 60 * 1000);
  console.log(
    `[` + new Date().toISOString() + `] ` + `ENTRYRELAY listening on ${LISTEN_HOST}:${LISTEN_PORT} (STARTTLS) -> next hop ${NEXT_HOP}`
  );
});

const OUTGOING_PORT = process.env.OUTGOING_PORT || "10026";
const dnsResolver = dns.promises;

async function resolveMx(domain) {
  try {
    const records = await dnsResolver.resolveMx(domain);
    records.sort((a, b) => a.priority - b.priority);
    return records[0].exchange;
  } catch {
    return domain;
  }
}

const outgoingServer = new SMTPServer({
  name: HOSTNAME,
  secure: false,
  authOptional: true,
  disabledCommands: ["STARTTLS", "AUTH"],
  onData(stream, session, callback) {
    const chunks = [];
    stream.on("data", (chunk) => chunks.push(chunk));
    stream.on("end", async () => {
      const raw = Buffer.concat(chunks);
      const envelope = {
        from: session.envelope.mailFrom.address,
        to: session.envelope.rcptTo.map((r) => r.address),
      };
      const byDomain = new Map();
      for (const addr of envelope.to) {
        const domain = addr.split("@")[1];
        if (!byDomain.has(domain)) byDomain.set(domain, []);
        byDomain.get(domain).push(addr);
      }
      const results = await Promise.allSettled(
        [...byDomain.entries()].map(async ([domain, recipients]) => {
          const mx = await resolveMx(domain);
          const transport = nodemailer.createTransport({
            host: mx,
            port: 25,
            secure: false,
            tls: { rejectUnauthorized: false },
          });
          try {
            await transport.sendMail({
              envelope: { from: envelope.from, to: recipients },
              raw,
            });
            console.log(
              `[` + new Date().toISOString() + `] ` + `OUTGOING DELIVERED from=<${envelope.from}> to=<${recipients.join(",")}> mx=${mx}`
            );
          } finally {
            transport.close();
          }
        })
      );
      const failures = results.filter((r) => r.status === "rejected");
      if (failures.length > 0) {
        for (const f of failures) {
          console.error(`[` + new Date().toISOString() + `] ` + `OUTGOING FAILED: ${f.reason?.message}`);
        }
        callback(new Error("delivery failed"));
      } else {
        callback();
      }
    });
    stream.on("error", (err) => callback(err));
  },
  onConnect(session, callback) {
    callback();
  },
  onMailFrom(address, session, callback) {
    callback();
  },
  onRcptTo(address, session, callback) {
    callback();
  },
});

const outgoingEnabled = process.env.OUTGOING_ENABLED  === '1' ? 1 : 0;

if (outgoingEnabled === 1) {
  outgoingServer.listen(OUTGOING_PORT, LISTEN_HOST, () => {
    console.log(
      `[` + new Date().toISOString() + `] ` + `OUTGOING listening on ${LISTEN_HOST}:${OUTGOING_PORT} -> external MX`
    );
    console.log(
      `[` + new Date().toISOString() + `] ` + `RECEIVING MAIL FOR: ${whitelist}`
    );
  });
} else {
  console.log(
    `[` + new Date().toISOString() + `] ` + `OUTGOING DISABLED`
  );
  console.log(
    `[` + new Date().toISOString() + `] ` + `RECEIVING MAIL FOR: ${whitelist}`
  );
}

function shutdown() {
  let pending = 2;
  const done = () => {
    pending--;
    if (pending === 0) process.exit(0);
  };
  server.close(() => {
    console.log(`[` + new Date().toISOString() + `] ` + `ENTRYRELAY closed`);
    done();
  });
  outgoingServer.close(() => {
    console.log(`[` + new Date().toISOString() + `] ` + `OUTGOING closed`);
    done();
  });
  setTimeout(() => {
    console.log(`[` + new Date().toISOString() + `] ` + `Forcing exit after timeout`);
    process.exit(1);
  }, 10000);
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);

const SRS_DOMAIN = process.env.SRS_DOMAIN;
const SRS_SECRET = process.env.SRS_SECRET;
const SRS_FORWARD_MX = (process.env.SRS_FORWARD_MX || "mail.protonmail.ch,mailsec.protonmail.ch")
  .split(",")
  .map((h) => h.trim())
  .filter(Boolean);
const SRS_RECIPIENTS = new Set([
  "info@obsidian.st",
  "sales@obsidian.st",
  "vertigo@obsidian.st",
]);
const SRS_BASE32 = "0123456789abcdefghijklmnopqrstuv";

function srsHash(ts, domain, local) {
  const h = crypto
    .createHmac("sha1", SRS_SECRET)
    .update(`${ts}=${domain}=${local}`)
    .digest();
  const v = ((h[0] & 0x7f) << 8) | h[1];
  return SRS_BASE32[v >> 10] + SRS_BASE32[(v >> 5) & 31] + SRS_BASE32[v & 31];
}

function srsTimestamp() {
  const now = new Date();
  const yday = Math.floor((now - Date.UTC(now.getUTCFullYear(), 0, 1)) / 86400000);
  return SRS_BASE32[now.getUTCDay()] + SRS_BASE32[Math.floor(yday / 7) % 32];
}

function srsRewrite(sender) {
  const at = sender.lastIndexOf("@");
  if (!SRS_SECRET || at < 1) return sender;
  const local = sender.slice(0, at);
  const domain = sender.slice(at + 1);
  const ts = srsTimestamp();
  const hash = srsHash(ts, domain.toLowerCase(), local.toLowerCase());
  const scheme = /^SRS[01]=/i.test(local) ? "SRS1" : "SRS0";
  return `${scheme}=${hash}=${ts}=${domain}=${local}@${SRS_DOMAIN}`;
}

async function forwardSrs(sender, recipients, raw) {
  const srsSender = srsRewrite(sender);
  const now = new Date();
  const headers =
    `Received: by ${SRS_DOMAIN}\r\n` +
    `\tfor <${recipients.join("> <")}>; ${now.toUTCString()}\r\n` +
    `Resent-Date: ${now.toUTCString()}\r\n` +
    `Resent-Sender: ${srsSender}\r\n` +
    `Resent-To: ${recipients.join(", ")}\r\n`;
  const message = Buffer.concat([Buffer.from(headers), raw]);
  let lastErr;
  for (const mx of SRS_FORWARD_MX) {
    const transport = nodemailer.createTransport({
      host: mx,
      port: 25,
      secure: false,
      requireTLS: true,
      name: HOSTNAME,
      tls: { rejectUnauthorized: false },
    });
    try {
      await transport.sendMail({ envelope: { from: srsSender, to: recipients }, raw: message });
      console.log(
        `[` + new Date().toISOString() + `] ` + `SRS FORWARDING from=<${sender}> srs=<${srsSender}> to=<${recipients.join(",")}> mx=${mx}`
      );
      return;
    } catch (err) {
      lastErr = err;
      console.error(
        `[` + new Date().toISOString() + `] ` + `SRS FORWARD FAILED mx=${mx}: ${err.message} from=<${sender}> to=<${recipients.join(",")}>`
      );
    } finally {
      transport.close();
    }
  }
  throw lastErr;
}

function reverseSrs(addr) {
  const at = addr.lastIndexOf("@");
  const local = addr.slice(0, at);
  const m = /^(SRS[01])=([0-9a-v]{3})=([0-9a-v]{2})=([^=]+)=(.+)$/i.exec(local);
  if (!SRS_SECRET || !m) throw new Error(`not an SRS address: ${addr}`);
  const [, , hash, ts, domain, origLocal] = m;
  const expect = srsHash(ts, domain.toLowerCase(), origLocal.toLowerCase());
  const a = Buffer.from(hash);
  const b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error(`bad SRS hash: ${addr}`);
  }
  return `${origLocal}@${domain}`;
}

async function deliverSrsReturn(sender, recipients, raw) {
  const byDomain = new Map();
  for (const addr of recipients) {
    const domain = addr.split("@")[1];
    if (!byDomain.has(domain)) byDomain.set(domain, []);
    byDomain.get(domain).push(addr);
  }
  const results = await Promise.allSettled(
    [...byDomain.entries()].map(async ([domain, rcpts]) => {
      const mx = await resolveMx(domain);
      const transport = nodemailer.createTransport({
        host: mx,
        port: 25,
        secure: false,
        tls: { rejectUnauthorized: false },
      });
      try {
        await transport.sendMail({ envelope: { from: sender, to: rcpts }, raw });
        console.log(
          `[` + new Date().toISOString() + `] ` + `SRS REVERSED from=<${sender}> to=<${rcpts.join(",")}> mx=${mx}`
        );
      } finally {
        transport.close();
      }
    })
  );
  const failures = results.filter((r) => r.status === "rejected");
  if (failures.length > 0) {
    for (const f of failures) {
      console.error(`[` + new Date().toISOString() + `] ` + `SRS REVERSE DELIVERY FAILED: ${f.reason?.message}`);
    }
    throw failures[0].reason;
  }
}

