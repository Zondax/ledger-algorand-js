// Ledger's own transports must still be accepted as they are: this file only
// type-checks (tsc), since @ledgerhq/hw-transport is a dev dependency.
import { describe, expectTypeOf, it } from 'vitest'
import type Transport from '@ledgerhq/hw-transport'
import { AlgorandApp, LedgerTransport } from '../index'

describe('LedgerTransport', () => {
  it('is satisfied by @ledgerhq/hw-transport', () => {
    expectTypeOf<Transport>().toExtend<LedgerTransport>()
    expectTypeOf<typeof AlgorandApp>().constructorParameters.toEqualTypeOf<
      [LedgerTransport]
    >()
  })
})
