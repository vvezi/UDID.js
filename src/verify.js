const { X509Certificate } = require("node:crypto");
const { execFile } = require("node:child_process");
const { mkdtemp, readFile, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { promisify } = require("node:util");
const run = promisify(execFile);

function validNow(cert) {
  const now = Date.now();
  return Date.parse(cert.validFrom) <= now && now <= Date.parse(cert.validTo);
}

function deviceVerifier(pem) {
  const issuers = (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [])
    .map(block => new X509Certificate(block));
  if (!issuers.length || issuers.some(c => !c.ca || !validNow(c))) {
    throw new Error("Expected current device issuing CA certificates");
  }

  return async function verify(body) {
    const dir = await mkdtemp(join(tmpdir(), "udid-"));
    const signer = join(dir, "signer.pem");
    try {
      // checks CMS sigs
      const task = run("openssl", ["cms", "-verify", "-binary", "-inform", "DER",
        "-noverify", "-signer", signer], { encoding: "buffer", timeout: 5000, maxBuffer: 2 ** 21 });
      task.child.stdin.on("error", () => {}); // invalid CMS mist close it early so beware
      task.child.stdin.end(body);
      const { stdout } = await task;
      const certificates = await readFile(signer, "utf8");
      if (certificates.split("-----BEGIN CERTIFICATE-----").length !== 2) return null;
      const leaf = new X509Certificate(certificates);
      if (leaf.ca || !validNow(leaf)) return null;
      return issuers.some(c => validNow(c) && leaf.checkIssued(c) && leaf.verify(c.publicKey))
        ? stdout : null;
    } catch (err) {
      if (typeof err.code === "number") return null;
      throw err;
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };
}

module.exports = deviceVerifier;