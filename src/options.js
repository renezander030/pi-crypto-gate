// Command-line options. A payment tool must not guess: an option it does not
// know, one without its value, or one given twice stops the command, because
// each of those would otherwise run under rules the caller did not mean.

const spec = (values, switches, positionals) => ({
  values: values.split(" ").filter(Boolean),
  switches: switches.split(" ").filter(Boolean),
  positionals,
});

/** What each command accepts: options with a value, switches, and how many plain words. */
export const COMMAND_OPTIONS = {
  demo: spec("", "", 0),
  propose: spec("to amount chain token action spender memo policy log", "json", 0),
  approve: spec("approver policy log", "", 1),
  execute: spec("policy log", "json", 1),
  receipts: spec("log", "json", 0),
  verify: spec("pubkey policy log", "json", 0),
  grants: spec("", "json", 0),
  keygen: spec("out", "approver gate force", 0),
  "zk init": spec("token params", "force", 0),
  "zk commit": spec("policy params", "json", 0),
  "zk prove": spec("account valid-for policy params log out", "json", 1),
  "zk verify": spec("", "json", 1),
  "fhe seal": spec("policy token keys bundle", "force", 0),
  "fhe evaluate": spec("to amount token chain bundle log out", "json", 0),
  "fhe open": spec("keys", "json", 1),
  "fhe apply": spec("bundle policy log", "json", 1),
  "fhe status": spec("bundle keys", "json", 0),
};

/** Free text, so an empty one is a legitimate value. */
const MAY_BE_BLANK = new Set(["memo"]);

export class UsageError extends Error {}

/**
 * Parse the words after a command. Options are `--name value` or `--name=value`.
 * @returns {{_: string[]}} options by name, plain words under `_`
 */
export function parseOptions(command, argv) {
  const accepted = COMMAND_OPTIONS[command];
  const args = { _: [] };
  const seen = new Set();
  const refuse = (message) => {
    throw new UsageError(`${command}: ${message}; see: pi-crypto-gate help`);
  };
  for (let i = 0; i < argv.length; i++) {
    const word = argv[i];
    if (!word.startsWith("--")) {
      if (args._.length >= accepted.positionals) refuse(`unexpected argument "${word}"`);
      args._.push(word);
      continue;
    }
    const eq = word.indexOf("=");
    const name = word.slice(2, eq === -1 ? undefined : eq);
    const takesValue = accepted.values.includes(name);
    if (!takesValue && !accepted.switches.includes(name)) refuse(`unknown option --${name}`);
    if (seen.has(name)) refuse(`--${name} given twice`);
    seen.add(name);
    if (!takesValue) {
      if (eq !== -1) refuse(`--${name} takes no value`);
      args[name] = true;
      continue;
    }
    let value = eq === -1 ? argv[i + 1] : word.slice(eq + 1);
    if (eq === -1) {
      if (value === undefined || value.startsWith("--")) refuse(`--${name} needs a value`);
      i++;
    }
    if (!value.trim() && !MAY_BE_BLANK.has(name)) refuse(`--${name} needs a value`);
    args[name] = value;
  }
  return args;
}
