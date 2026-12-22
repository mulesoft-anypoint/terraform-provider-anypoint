data "anypoint_rolegroup" "result" {
  id     = "ROLEGROUP_ID"
  org_id = "ORG_ID"
}

output "rg" {
  value = data.anypoint_rolegroup.result
}