// Prints the lab personas' DIDs as JSON (lab.sh writes the allow file from this before `serve`).
import { persona } from "./oob.mjs";
const out = { alice: persona("alice", 21).did, bob: persona("bob", 23).did, mallory: persona("mallory", 22).did };
console.log(JSON.stringify(out));
