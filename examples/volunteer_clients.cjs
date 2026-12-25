// SPDX-License-Identifier: AGPL-3.0-or-later
// Run with Node.js after building the four trial images. All test data stays in disposable containers.
const crypto = require("node:crypto"),
  assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const run = (args, input) => {
  const p = spawnSync("docker", args, {
    input,
    timeout: 95000,
    maxBuffer: 16000000,
  });
  if (p.status !== 0)
    throw Error(
      "docker " + args[0] + " failed " + p.stderr.toString().slice(-160),
    );
  return p.stdout;
};
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const id = "k34-" + crypto.randomBytes(5).toString("hex"),
  clients = [],
  net = id + "-net";
const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const iss =
  "kitsulan:" +
  publicKey
    .export({ format: "der", type: "spki" })
    .subarray(-32)
    .toString("hex");
const enc = (x) => Buffer.from(JSON.stringify(x)).toString("base64url");
function token(namespace, action, fields) {
  if (["cas:swarm4", "cas:swarm_state", "cas:revoke_swarm"].includes(action)) {
    const alias = (scope) => crypto.createHash("sha256").update(JSON.stringify([scope, fields.sub])).digest("base64url");
    fields = {...fields, sub: alias(namespace), source: alias(fields.resource)};
  }
  const iat = Math.floor(Date.now() / 1000);
  const input =
    enc({ alg: "EdDSA", typ: "JWT" }) +
    "." +
    enc({
      iss,
      namespace,
      action,
      iat,
      sub: "core",
      exp: iat + 600,
      ...fields,
    });
  return (
    input +
    "." +
    crypto.sign(null, Buffer.from(input), privateKey).toString("base64url")
  );
}
function create(name, image, ...args) {
  const who = id + name;
  run([
    "run",
    "-d",
    "--pull",
    "never",
    "--network",
    net,
    "--name",
    who,
    ...args.slice(0, args.indexOf("--")),
    image,
    ...args.slice(args.indexOf("--") + 1),
  ]);
  clients.push(who);
  return who;
}
function shell(who, cmd, body) {
  return run(["exec", "-i", who, "sh", "-ec", cmd], body);
}
async function until(test, label) {
  for (let i = 0; i < 60; i++) {
    if (test()) return;
    await wait(750);
  }
  throw Error("timeout " + label);
}
async function trial() {
  run(["network", "create", "--internal", net]);
  try {
    const secret = crypto.randomBytes(32).toString("hex");
    const peer = create(
      "-peer",
      "kitsulan-k1034-peer:trial",
      "-e",
      "KITSUNEBI_PEER_TOKEN=" + secret,
      "--",
    );
    const node = create(
      "-node",
      "kitsulan-k1034-node:trial",
      "-e",
      "KITSUNEBI_TRUSTED_ISSUERS=" + iss,
      "-e",
      "KITSUNEBI_PEER_TOKEN=" + secret,
      "-e",
      "KITSUNEBI_PEER_URL=http://" + peer + ":4300",
      "--",
    );
    const client = "kitsulan-k1034-clients:trial";
    const a = create("-q", client, "--", "sleep", "900"),
      b = create(
        "-t",
        "kitsulan-k1034-transmission:trial",
        "--",
        "sleep",
        "900",
      );
    console.log(
      shell(b, "transmission-daemon --version 2>&1").toString().trim(),
    );
    const host = run([
      "inspect",
      "-f",
      "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
      node,
    ])
      .toString()
      .trim();
    console.log(shell(a, "qbittorrent-nox --version").toString().trim());
    function http(
      ns,
      method,
      path,
      action,
      fields,
      body = Buffer.alloc(0),
      expected = 200,
    ) {
      const payload = Buffer.concat([
        Buffer.from(
          JSON.stringify([
            host,
            method,
            "/v1/ns/" + ns + path,
            token(ns, action, fields),
          ]) + "\n",
        ),
        body,
      ]);
      const r = run(
        [
          "exec",
          "-i",
          a,
          "python3",
          "-c",
          `import http.client,json,sys
ip,m,u,t=json.loads(sys.stdin.buffer.readline())
conn=http.client.HTTPConnection(ip,4200,timeout=10)
conn.request(m,u,sys.stdin.buffer.read(),{"kitsunebi-passport":t})
r=conn.getresponse()
sys.stdout.buffer.write(str(r.status).encode()+r.read())`,
        ],
        payload,
      );
      assert.equal(
        Number(r.subarray(0, 3)),
        expected,
        method + " " + action + " status " + r.subarray(0, 3),
      );
      return r.subarray(3);
    }
    const ready = () =>
      shell(
        a,
        "python3 -c 'import socket; socket.create_connection((\"" +
          host +
          "\",4200),1)' 2>/dev/null && echo yes || true",
      ).length > 0;
    await until(ready, "server");
    const bytes = crypto.randomBytes(4300000),
      groups = ["kitsulan:guild:41", "kitsulan:guild:42"];
    const files = groups.map((ns, i) => {
      const hash = JSON.parse(
        http(
          ns,
          "PUT",
          "/blob",
          "cas:upload",
          { max_bytes: bytes.length },
          bytes,
          201,
        ),
      ).blake3;
      const scope = { resource: "blake3:" + hash },
        grant = { ...scope, sub: String(101 + i), epoch: 0, serial: 1 };
      http(ns, "POST", "/blob/" + hash + "/ref", "cas:ref", scope);
      const torrent = http(
        ns,
        "GET",
        "/blob/" + hash + "/torrent?name=trial.bin",
        "cas:swarm4",
        grant,
      );
      const count = () =>
        JSON.parse(
          http(ns, "GET", "/blob/" + hash + "/swarm", "cas:download", scope),
        ).seeders;
      return { ns, hash, grant, torrent, count };
    });
    assert.equal(files[0].hash, files[1].hash);
    const launch = (who, i) => {
      shell(who, "mkdir -p /data; cat >/tmp/trial.torrent", files[i].torrent);
      const cmd =
        i === 0
          ? "mkdir -p /root/.config/qBittorrent; printf '[LegalNotice]\\nAccepted=true\\n[Preferences]\\nBittorrent\\\\DHT=false\\nBittorrent\\\\PeX=false\\n' >/root/.config/qBittorrent/qBittorrent.conf; qbittorrent-nox --save-path=/data /tmp/trial.torrent"
          : "transmission-daemon -f --peerport 51413 -w /data -g /tmp/tr -r 127.0.0.1 & sleep 2; transmission-remote -a /tmp/trial.torrent; wait";
      run([
        "exec",
        "-d",
        who,
        "sh",
        "-ec",
        "(" + cmd + ") >/tmp/client.log 2>&1",
      ]);
    };
    const done = (who) =>
      shell(who, "sha256sum /data/trial.bin 2>/dev/null || true")
        .toString()
        .startsWith(crypto.createHash("sha256").update(bytes).digest("hex"));
    launch(a, 0);
    await until(() => done(a), "qBittorrent web seed");
    await until(() => files[0].count() === 1, "qBittorrent announce");
    assert.equal(files[1].count(), 0);
    console.log("qBittorrent full file OK, other community empty");
    launch(b, 1);
    await until(() => done(b), "Transmission web seed");
    await until(() => files[1].count() === 1, "Transmission announce");
    assert.equal(files[0].count(), 1);
    console.log("Transmission full file OK, isolated counts 1/1");
    const f = files[0];
    const rpc = (code) =>
      run(["exec", node, "/app/bin/kitsunebi", "rpc", code]).toString().trim();
    const prefix =
      'alias Kitsunebi.{Peer,Torrent,Tracker}; hash=Base.decode16!("' +
      f.hash +
      '",case: :lower); {:ok,t}=Torrent.bare(hash,"trial.bin"); [swarm]=Torrent.swarms(hash); ';
    const getPeer =
      'p=Enum.find(Tracker.peers([swarm]), &(&1.person=={"' +
      iss +
      '","101"})); ';
    const received = rpc(
      prefix +
        getPeer +
        '{:ok,true,_}=Peer.probe(t,{p.ip,p.port}); {:ok,_}=Peer.recall("' +
        f.hash +
        '",t,[{p.ip,p.port}],swarm); IO.puts("started")',
    );
    assert.ok(received.endsWith("started"));
    await until(
      () =>
        shell(peer, "find /recall -type f -size 4300000c -exec sha256sum {} +")
          .toString()
          .includes(crypto.createHash("sha256").update(bytes).digest("hex")),
      "peer recall",
    );
    console.log(
      "Verified piece and restored full file from qBittorrent without web seed",
    );
    http(f.ns, "POST", "/swarm/revoke", "cas:swarm_state", {
      ...f.grant,
      serial: 2,
      seq: 2,
      blocked: false,
    });
    assert.equal(f.count(), 0);
    assert.equal(files[1].count(), 1);
    const oldIp = run([
      "inspect",
      "-f",
      "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
      b,
    ]).toString();
    shell(b, "transmission-remote --exit");
    await wait(2500);
    const started = Date.now();
    const closed = rpc(
      prefix +
        "{:ok,false,_}=Peer.probe(t,{{" +
        oldIp.trim().replaceAll(".", ",") +
        '},51413}); IO.puts("closed")',
    );
    assert.ok(closed.endsWith("closed"));
    console.log("Closed peer port not counted as verified, ms",Date.now()-started);

    run(["restart", node]);
    await until(ready, "restart");
    http(f.ns, "POST", "/key", "cas:swarm4", f.grant, undefined, 403);
    assert.equal(files[1].count(), 0);
    console.log(
      "Scoped revoke 0/1, restart cleared live peers and retained revocation",
    );
    const moved = create(
      "-moved",
      "kitsulan-k1034-transmission:trial",
      "--",
      "sleep",
      "900",
    );
    assert.notEqual(
      oldIp,
      run([
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        moved,
      ]).toString(),
    );
    launch(moved, 1);
    await until(() => done(moved) && files[1].count() === 1, "new address");
    assert.equal(f.count(), 0);
    console.log("Same Transmission pass at a new IP after restart OK");
  } finally {
    for (const who of clients.reverse()) run(["rm", "-fv", who]);
    run(["network", "rm", net]);
  }
}
trial().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
