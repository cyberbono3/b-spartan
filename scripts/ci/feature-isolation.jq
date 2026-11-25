def reject($message): error($message);
def expected_packages:
  {
    "b-spartan-core": "b-spartan-core v0.1.0 (\($root)/crates/core)",
    "b-spartan-pcs": "b-spartan-pcs v0.1.0 (\($root)/crates/pcs)",
    "b-spartan": "b-spartan v0.1.0 (\($root)/crates/protocol)",
    "b-spartan-tests": "b-spartan-tests v0.1.0 (\($root)/crates/testing)",
    "ligerito": "ligerito v0.8.0"
  };
def parse_line:
  sub(" \\(\\*\\)$"; "") | split("|")
  | if length != 2 then reject("malformed feature graph: column count") else . end
  | if (.[0] | test("^[A-Za-z0-9_-]+ v[0-9]+\\.[0-9]+\\.[0-9]+([-+][A-Za-z0-9.+-]+)?( [^|]+)?$"))
      and (.[1] | test("^([A-Za-z0-9_.+-]+(,[A-Za-z0-9_.+-]+)*)?$"))
    then {identity: .[0], name: (.[0] | split(" ")[0]), features: (.[1] | split(","))}
    else reject("malformed feature graph: package or features") end;
split("\n") | if .[-1] == "" then .[:-1] else . end
| if length == 0 then reject("empty feature graph") else . end
| map(parse_line) as $nodes
| expected_packages as $expected
| if $nodes[0].identity != $expected[$package] then reject("wrong feature graph root") else . end
| (["b-spartan-core", "b-spartan-pcs", "ligerito"]
   + (if $package == "b-spartan-pcs" then [] else ["b-spartan"] end)
   + (if $package == "b-spartan-tests" then ["b-spartan-tests"] else [] end)) as $required
| if any($required[]; . as $name | all($nodes[]; .name != $name))
  then reject("missing required feature graph package") else . end
| if any($nodes[]; . as $node | $expected | has($node.name) and .[$node.name] != $node.identity)
  then reject("unexpected feature graph package identity") else . end
| [$nodes[] | select(.name == "b-spartan" or .name == "b-spartan-pcs"
    or .name == "b-spartan-tests" or .name == "ligerito")
    | select(.features | index("prover")) | .name] | unique
| if length > 0 then reject("prover feature enabled: " + join(", ")) else true end
