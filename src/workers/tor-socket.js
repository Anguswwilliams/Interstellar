import { lookup as lookupHost, Resolver } from "node:dns/promises";
import net from "node:net";

const SOCKS_METHOD_NO_AUTH = Buffer.from([0x05, 0x01, 0x00]);
const SOCKS_CONNECT = 0x01;

function parsePort(value, name, fallback) {
  const port = value === undefined || value === "" ? fallback : Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${name} must be an integer from 1 to 65535`);
  }
  return port;
}

function ipv6Bytes(address) {
  let value = address.toLowerCase();
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    const ipv4 = value.slice(lastColon + 1).split(".").map(Number);
    value = `${value.slice(0, lastColon)}:${((ipv4[0] << 8) | ipv4[1]).toString(16)}:${((ipv4[2] << 8) | ipv4[3]).toString(16)}`;
  }

  const halves = value.split("::");
  if (halves.length > 2) throw new Error("Invalid IPv6 address");
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || missing < 0) throw new Error("Invalid IPv6 address");
  const words = [...left, ...Array(missing).fill("0"), ...right].map(word => Number.parseInt(word, 16));
  if (words.length !== 8 || words.some(word => !Number.isInteger(word) || word < 0 || word > 0xffff)) {
    throw new Error("Invalid IPv6 address");
  }
  return Buffer.from(words.flatMap(word => [word >> 8, word & 0xff]));
}

function encodeAddress(hostname) {
  const family = net.isIP(hostname);
  if (family === 4) return Buffer.concat([Buffer.from([0x01]), Buffer.from(hostname.split(".").map(Number))]);
  if (family === 6) return Buffer.concat([Buffer.from([0x04]), ipv6Bytes(hostname)]);

  const domain = Buffer.from(hostname);
  if (domain.length < 1 || domain.length > 255) throw new Error("SOCKS destination hostname must be 1-255 bytes");
  return Buffer.concat([Buffer.from([0x03, domain.length]), domain]);
}

function createTorDnsLookup(server) {
  const resolver = new Resolver();
  resolver.setServers([server]);

  return async hostname => {
    const answers = await Promise.allSettled([resolver.resolve4(hostname), resolver.resolve6(hostname)]);
    const addresses = answers.flatMap(result => (result.status === "fulfilled" ? result.value : []));
    if (addresses.length === 0) {
      const failure = answers.find(result => result.status === "rejected")?.reason;
      throw failure ?? new Error(`Tor DNS could not resolve ${hostname}`);
    }
    return addresses;
  };
}

export async function loadTorProxyConfig(env = process.env) {
  const host = env.TOR_SOCKS_HOST?.trim();
  if (!host) return null;
  if (/\s|:\/\//.test(host)) throw new Error("TOR_SOCKS_HOST must be a hostname or IP address, without a scheme");

  const port = parsePort(env.TOR_SOCKS_PORT, "TOR_SOCKS_PORT", 9050);
  const dnsHost = env.TOR_DNS_HOST?.trim() || host;
  if (/\s|:\/\//.test(dnsHost)) throw new Error("TOR_DNS_HOST must be a hostname or IP address, without a scheme");
  const dnsPort = parsePort(env.TOR_DNS_PORT, "TOR_DNS_PORT", 9053);
  const dnsAddresses = await lookupHost(dnsHost, { all: true });
  if (dnsAddresses.length === 0) throw new Error(`TOR_DNS_HOST did not resolve: ${dnsHost}`);

  const address = dnsAddresses[0].address;
  const dnsServer = net.isIPv6(address) ? `[${address}]:${dnsPort}` : `${address}:${dnsPort}`;
  return {
    host,
    port,
    dnsServer,
    lookup: createTorDnsLookup(dnsServer),
  };
}

export class TorSocksTCPSocket {
  constructor(hostname, port, proxy) {
    this.hostname = hostname;
    this.port = port;
    this.proxy = proxy;
    this.socket = null;
    this.chunks = [];
    this.waiters = [];
    this.readBuffer = Buffer.alloc(0);
    this.ended = false;
    this.failure = null;
    this.consumerPaused = false;
    this.backpressurePaused = false;
  }

  async connect() {
    const socket = new net.Socket();
    this.socket = socket;
    socket.setNoDelay(true);

    let rejectConnect;
    const connected = new Promise((resolve, reject) => {
      rejectConnect = reject;
      socket.once("connect", () => {
        rejectConnect = null;
        resolve();
      });
    });

    socket.on("data", chunk => this.onData(chunk));
    socket.on("end", () => this.finish());
    socket.on("close", () => this.finish());
    socket.on("error", error => {
      this.failure = error;
      rejectConnect?.(error);
      this.finish();
    });

    socket.connect({ host: this.proxy.host, port: this.proxy.port });

    try {
      await connected;
      socket.write(SOCKS_METHOD_NO_AUTH);
      const method = await this.readExactly(2);
      if (method[0] !== 0x05 || method[1] !== 0x00) throw new Error("Tor SOCKS proxy requires unsupported authentication");

      const address = encodeAddress(this.hostname);
      const destinationPort = Buffer.alloc(2);
      destinationPort.writeUInt16BE(this.port);
      socket.write(Buffer.concat([Buffer.from([0x05, SOCKS_CONNECT, 0x00]), address, destinationPort]));

      const reply = await this.readExactly(4);
      if (reply[0] !== 0x05) throw new Error("Invalid response from Tor SOCKS proxy");
      if (reply[1] !== 0x00) throw new Error(`Tor SOCKS connection failed with status ${reply[1]}`);

      if (reply[3] === 0x01) await this.readExactly(4);
      else if (reply[3] === 0x04) await this.readExactly(16);
      else if (reply[3] === 0x03) {
        const length = await this.readExactly(1);
        await this.readExactly(length[0]);
      } else {
        throw new Error("Invalid address type in Tor SOCKS response");
      }
      await this.readExactly(2);
    } catch (error) {
      this.close();
      throw error;
    }
  }

  onData(chunk) {
    const waiter = this.waiters.shift();
    if (waiter) waiter(chunk);
    else this.chunks.push(chunk);
    this.updateBackpressure();
  }

  finish() {
    if (this.ended) return;
    this.ended = true;
    for (const waiter of this.waiters.splice(0)) waiter(null);
  }

  async nextChunk() {
    if (this.chunks.length) {
      const chunk = this.chunks.shift();
      this.updateBackpressure();
      return chunk;
    }
    if (this.ended) return null;
    return new Promise(resolve => this.waiters.push(resolve));
  }

  async readExactly(length) {
    while (this.readBuffer.length < length) {
      const chunk = await this.nextChunk();
      if (!chunk) throw this.failure ?? new Error("Tor SOCKS connection closed during handshake");
      this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
    }
    const result = this.readBuffer.subarray(0, length);
    this.readBuffer = this.readBuffer.subarray(length);
    return result;
  }

  async recv() {
    if (this.readBuffer.length) {
      const chunk = this.readBuffer;
      this.readBuffer = Buffer.alloc(0);
      return chunk;
    }
    return this.nextChunk();
  }

  async send(data) {
    if (!this.socket || this.socket.destroyed) throw this.failure ?? new Error("Tor SOCKS connection is closed");
    await new Promise((resolve, reject) => {
      this.socket.write(data, error => (error ? reject(error) : resolve()));
    });
  }

  close() {
    this.socket?.end();
    this.finish();
  }

  pause() {
    this.consumerPaused = true;
    this.updateBackpressure();
  }

  resume() {
    this.consumerPaused = false;
    this.updateBackpressure();
  }

  updateBackpressure() {
    if (!this.socket) return;
    if (this.consumerPaused || this.chunks.length >= 128) {
      if (!this.backpressurePaused) this.socket.pause();
      this.backpressurePaused = true;
    } else if (this.chunks.length < 64) {
      if (this.backpressurePaused) this.socket.resume();
      this.backpressurePaused = false;
    }
  }
}
