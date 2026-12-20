// Reference oracle: Node's built-in WHATWG URL (the ada parser).
// Reads one JSON object per line: {"input": str, "base": str|null}
// Writes one JSON object per line with every getter, or {"failure": true}.
import { createInterface } from "node:readline";

const GETTERS = ["href", "origin", "protocol", "username", "password", "host",
                 "hostname", "port", "pathname", "search", "hash"];

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  if (!line) continue;
  const { input, base } = JSON.parse(line);
  let out;
  try {
    const url = base == null ? new URL(input) : new URL(input, base);
    out = Object.fromEntries(GETTERS.map((name) => [name, url[name]]));
  } catch {
    out = { failure: true };
  }
  process.stdout.write(JSON.stringify(out) + "\n");
}
