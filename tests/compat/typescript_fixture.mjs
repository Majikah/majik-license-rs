import { readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [repository, inputPath, outputPath] = process.argv.slice(2);

if (!repository || !inputPath || !outputPath) {
  throw new Error("Usage: node typescript_fixture.mjs <typescript-repo> <document.json> <output.mjklic>");
}

const entrypoint = pathToFileURL(join(resolve(repository), "dist", "index.js")).href;
const sdk = await import(entrypoint);
const factory = new sdk.MajikLicenseFactory({
  cbor: new sdk.CborXDeterministicCodec(),
  json: new sdk.StrictJsonCodecV1(),
});
const document = JSON.parse(await readFile(inputPath, "utf8"));
const license = factory.fromJSON(document);
await writeFile(outputPath, license.toBytes());
