// test double: prints the token line in two chunks (partial first), stays alive; records its args
import { appendFileSync } from "node:fs";
appendFileSync(process.env.FAKE_ARGS, process.argv.slice(2).join(" ") + "\n");
const tok = "T" + Math.random().toString(36).slice(2, 12) + "END";
process.stdout.write("dsh web: http://127.0.0.1:3098/?token=" + tok.slice(0, 5));
setTimeout(() => process.stdout.write(tok.slice(5) + "\n"), 400);
setInterval(() => {}, 1e6);
