import test from 'node:test'
import assert from 'node:assert/strict'
import { evaluateMcpServerAccess, resolveTenantMcpPolicy } from '../src/tenant-policy.ts'

test('restricts stdio MCP servers to admin and enforces allowlist per tenant', () => {
  const member = resolveTenantMcpPolicy({
    XWORKMATE_TENANT_ID: 'bob@svc.plus',
    XWORKMATE_TENANT_ROLE: 'member',
    XWORKMATE_WORKSPACES_ROOT: '/mnt/xworkmate',
    XWORKMATE_MCP_ALLOWLIST: 'butler,docs',
  })
  assert.equal(member.stateDir, '/mnt/xworkmate/tenants/bob_svc.plus/mcp')
  assert.equal(evaluateMcpServerAccess(member, { name: 'butler', transport: 'stdio' }).allowed, false)
  assert.equal(evaluateMcpServerAccess(member, { name: 'butler', transport: 'streamable-http' }).allowed, true)
  assert.equal(evaluateMcpServerAccess(member, { name: 'evil', transport: 'streamable-http' }).allowed, false)

  const admin = resolveTenantMcpPolicy({ XWORKMATE_TENANT_ID: 'root', XWORKMATE_TENANT_ROLE: 'admin' })
  assert.equal(evaluateMcpServerAccess(admin, { name: 'local-tool', transport: 'stdio' }).allowed, true)
})
