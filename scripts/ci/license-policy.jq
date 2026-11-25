def reject($message): error($message);
if length != 1 then reject("invalid license metadata: expected one document") else .[0] end
| if type != "object" then reject("invalid license metadata: expected object") else . end
| if .version != 1 or (.packages | type) != "array"
    or (.workspace_members | type) != "array"
  then reject("invalid license metadata: required fields") else . end
| if (.packages | length) == 0 or (.workspace_members | length) == 0
  then reject("invalid license metadata: empty package inventory") else . end
| if any(.packages[]; type != "object")
    or any(.workspace_members[]; type != "string" or length == 0)
  then reject("invalid license metadata: package or member type") else . end
| if any(.packages[]; (.id | type) != "string" or (.id | length) == 0 or (has("publish") | not))
  then reject("invalid license metadata: package identity or publication field") else . end
| if any(.packages[]; .publish != null and (.publish | type) != "array")
  then reject("invalid license metadata: publication type") else . end
| if any(.packages[]; .publish != null and any(.publish[]; type != "string"))
  then reject("invalid license metadata: publication registry") else . end
| [.packages[].id] as $ids
| if ($ids | length) != ($ids | unique | length)
    or (.workspace_members | length) != (.workspace_members | unique | length)
    or any(.workspace_members[]; . as $id | $ids | index($id) == null)
  then reject("invalid license metadata: inconsistent package inventory") else . end
| .workspace_members as $members
| [.packages[] | select(.publish == [] and (.id as $id | $members | index($id) == null))]
| if length > 0 then reject("external private package: " + (map(.id) | join(", ")))
  else true end
