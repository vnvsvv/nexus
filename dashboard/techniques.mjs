import {readFileSync} from "node:fs";
import {load} from "js-yaml";

// Resolve the shared labels once on the build host. The browser needs no YAML parser.
const mapping=load(readFileSync(new URL("../contracts/attack-mapping.yaml",import.meta.url),"utf8"));
export const techniques=mapping.techniques;
