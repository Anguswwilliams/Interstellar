import assert from "node:assert/strict";
import net from "node:net";
import { afterEach, test } from "node:test";
import { TorSocksTCPSocket } from "./tor-socket.js";

const servers = [];

afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise(resolve => server.close(resolve))));
});

test("Tor SOCKS socket requests the destination hostname and forwards stream data", async () => {
  let connectRequest;
  const server = net.createServer(socket => {
    let stage = 0;
    let buffered = Buffer.alloc(0);

    socket.on("data", data => {
      buffered = Buffer.concat([buffered, data]);
      if (stage === 0 && buffered.length >= 3) {
        assert.deepEqual([...buffered.subarray(0, 3)], [0x05, 0x01, 0x00]);
        buffered = buffered.subarray(3);
        stage++;
        socket.write(Buffer.from([0x05, 0x00]));
      }
      if (stage === 1 && buffered.length >= 7) {
        const domainLength = buffered[4];
        const requestLength = 7 + domainLength;
        if (buffered.length < requestLength) return;
        connectRequest = buffered.subarray(0, requestLength);
        buffered = buffered.subarray(requestLength);
        stage++;
        socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
      }
      if (stage === 2 && buffered.length) {
        socket.write(buffered);
        buffered = Buffer.alloc(0);
      }
    });
  });
  servers.push(server);
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const socket = new TorSocksTCPSocket("example.invalid", 443, { host: "127.0.0.1", port: address.port });

  await socket.connect();
  assert.equal(connectRequest[3], 0x03);
  assert.equal(connectRequest.subarray(5, 5 + connectRequest[4]).toString(), "example.invalid");
  assert.equal(connectRequest.readUInt16BE(connectRequest.length - 2), 443);

  await socket.send(Buffer.from("through tor"));
  assert.equal((await socket.recv()).toString(), "through tor");
  socket.close();
});
