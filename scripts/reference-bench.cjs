/*
 * Reference experiment for environments with Node.js 24.22.3/OpenSSL 3.5.9.
 * Both peers run in one process. The output uses pqcbench's CSV schema.
 */
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const context = "pqc-mtu-bench/v2";
const empty = Buffer.alloc(0);
const kemSizes = new Map([[768, [1184, 1088]], [512, [800, 768]], [1024, [1568, 1568]]]);
const modes = [
    { name: "x25519", classic: true },
    ...[768, 512, 1024].flatMap((size) => [
        { name: `ml-kem-${size}`, size, classic: false },
        { name: `x25519+ml-kem-${size}`, size, classic: true },
    ]),
];

function keypair(name) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync(name);
    return [privateKey, publicKey.export({ format: "raw-public" })];
}

function publicKey(name, bytes) {
    const encoded = bytes.toString("base64url");
    const key = name === "x25519"
        ? { kty: "OKP", crv: "X25519", x: encoded }
        : { kty: "AKP", alg: name.toUpperCase(), pub: encoded };
    return crypto.createPublicKey({ key, format: "jwk" });
}

function exchange(privateKey, peer) {
    return crypto.diffieHellman({ privateKey, publicKey: publicKey("x25519", peer) });
}

function deriveKeys(name, shared, m1, m2) {
    const label = `${context}/${name}`;
    const hash = crypto.createHash("sha256");
    for (const field of [Buffer.from(label), m1, m2]) {
        const length = Buffer.alloc(4);
        length.writeUInt32BE(field.length);
        hash.update(length).update(field);
    }
    const transcript = hash.digest();
    const material = Buffer.from(crypto.hkdfSync(
        "sha256", shared, transcript, `${label}/session-and-confirmation`, 64,
    ));
    const tag = crypto.createHmac("sha256", material.subarray(32))
        .update(`${context}/client-finish/`).update(transcript).digest();
    return [material.subarray(0, 32), tag];
}

function protocol({ name, classic, size }) {
    const kem = size ? `ml-kem-${size}` : undefined;
    const offset = classic ? 32 : 0;
    const [publicBytes, ciphertextBytes] = kemSizes.get(size) || [0, 0];

    function hello() {
        const [xKey, xPublic] = classic ? keypair("x25519") : [null, empty];
        const [kemKey, kemPublic] = kem ? keypair(kem) : [null, empty];
        return { xKey, kemKey, message: Buffer.concat([xPublic, kemPublic]) };
    }

    function server(m1) {
        if (m1.length !== offset + publicBytes) throw new Error("invalid M1 length");
        const [xKey, xPublic] = classic ? keypair("x25519") : [null, empty];
        const xSecret = classic ? exchange(xKey, m1.subarray(0, offset)) : empty;
        const { ciphertext, sharedKey } = kem
            ? crypto.encapsulate(publicKey(kem, m1.subarray(offset)))
            : { ciphertext: empty, sharedKey: empty };
        const message = Buffer.concat([xPublic, ciphertext]);
        const [key, tag] = deriveKeys(name, Buffer.concat([xSecret, sharedKey]), m1, message);
        return { key, tag, message };
    }

    function finish(client, m2) {
        if (m2.length !== offset + ciphertextBytes) throw new Error("invalid M2 length");
        const xSecret = classic ? exchange(client.xKey, m2.subarray(0, offset)) : empty;
        const kemSecret = kem ? crypto.decapsulate(client.kemKey, m2.subarray(offset)) : empty;
        return deriveKeys(name, Buffer.concat([xSecret, kemSecret]), client.message, m2);
    }

    function confirm(state, m3) {
        if (m3.length !== 32 || !crypto.timingSafeEqual(state.tag, m3)) {
            throw new Error("M3: key confirmation failed");
        }
        return state.key;
    }

    function handshake() {
        const client = hello();
        const response = server(client.message);
        const [key, m3] = finish(client, response.message);
        if (!confirm(response, m3).equals(key)) throw new Error("session keys differ");
        return [client.message, response.message, m3];
    }

    return { hello, server, finish, confirm, handshake };
}

function buildSeries() {
    const series = [];
    const add = (mode, op, fn) => series.push({ mode, op, fn });
    const [key, peer] = keypair("x25519");
    add("control", "timer_baseline", () => undefined);
    add("x25519", "keygen_and_public", () => keypair("x25519"));
    add("x25519", "dh_exchange", () => exchange(key, peer));

    for (const size of kemSizes.keys()) {
        const name = `ml-kem-${size}`;
        const [secret, share] = keypair(name);
        const publicHandle = publicKey(name, share);
        const { ciphertext } = crypto.encapsulate(publicHandle);
        add(name, "kem_keygen", () => keypair(name));
        add(name, "kem_encaps", () => crypto.encapsulate(publicHandle));
        add(name, "kem_decaps", () => crypto.decapsulate(secret, ciphertext));
    }

    for (const mode of modes) {
        const exchangeMode = protocol(mode);
        const client = exchangeMode.hello();
        const response = exchangeMode.server(client.message);
        const [, confirmation] = exchangeMode.finish(client, response.message);
        exchangeMode.handshake();
        add(mode.name, "client_hello", exchangeMode.hello);
        add(mode.name, "server_flight", () => exchangeMode.server(client.message));
        add(mode.name, "client_finish", () => exchangeMode.finish(client, response.message));
        add(mode.name, "server_finish", () => exchangeMode.confirm(response, confirmation));
        add(mode.name, "handshake", exchangeMode.handshake);
    }
    return series;
}

function run(output, quick) {
    const runs = quick ? 2 : 21;
    const iterations = quick ? 20 : 400;
    const warmup = quick ? 3 : 20;
    const seed = 2026;
    output = path.resolve(output);
    if (fs.existsSync(output)) throw new Error(`${output} already exists`);
    const series = buildSeries();
    const env = {
        schema: 2,
        timestamp_utc: new Date().toISOString(),
        implementation: "node-reference",
        platform: `${os.platform()}-${os.release()}-${os.arch()}`,
        cpu: os.cpus()[0]?.model,
        node: process.version,
        openssl: process.versions.openssl,
        modes: modes.map((mode) => mode.name),
        series: series.map(({ mode, op }) => [mode, op]),
        runs, iterations, warmup, seed,
    };
    fs.mkdirSync(path.dirname(output), { recursive: true });
    const stage = fs.mkdtempSync(path.join(path.dirname(output), ".node-reference-"));
    let state = seed;
    try {
        const raw = path.join(stage, "raw.csv");
        fs.writeFileSync(raw, "mode,op,run,iteration,ns\n");
        for (let run = 1; run <= runs; run++) {
            for (let i = series.length - 1; i > 0; i--) {
                state = (Math.imul(1664525, state) + 1013904223) >>> 0;
                const j = state % (i + 1);
                [series[i], series[j]] = [series[j], series[i]];
            }
            for (const { mode, op, fn } of series) {
                for (let i = 0; i < warmup; i++) fn();
                const samples = new Array(iterations);
                for (let i = 0; i < iterations; i++) {
                    const start = process.hrtime.bigint();
                    fn();
                    samples[i] = process.hrtime.bigint() - start;
                }
                fs.appendFileSync(raw, samples.map((ns, i) => `${mode},${op},${run},${i + 1},${ns}\n`).join(""));
            }
            console.error(`reference run ${run}/${runs}`);
        }
        fs.writeFileSync(path.join(stage, "environment.json"), JSON.stringify(env, null, 2) + "\n");
        fs.renameSync(stage, output);
    } finally {
        fs.rmSync(stage, { recursive: true, force: true });
    }
}

if (require.main === module) {
    const [output = "results/node-reference", ...options] = process.argv.slice(2);
    run(output, options.includes("--quick"));
}

module.exports = { deriveKeys, modes, protocol };
