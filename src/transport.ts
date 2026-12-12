/**
 * What AlgorandApp needs from a transport: one APDU out, its answer back.
 *
 * Transports from @ledgerhq/hw-transport (TransportWebHID, TransportWebUSB,
 * TransportNodeHid...) already have this shape and can be passed as they
 * are. Anything else (a WebHID or WebUSB transport of your own, an adapter
 * over Ledger's Device Management Kit) only has to implement `send`.
 */
export interface LedgerTransport {
  /**
   * Sends the APDU `cla ins p1 p2 Lc data` and resolves to the device's
   * answer: its payload followed by the two-byte status word.
   *
   * `statusList` lists the status words the caller treats as answers
   * rather than failures. A transport may resolve with any status word, or
   * reject for one not in the list, as @ledgerhq/hw-transport does, with an
   * error carrying it as `statusCode`. AlgorandApp handles both.
   */
  send(
    cla: number,
    ins: number,
    p1: number,
    p2: number,
    data?: Buffer,
    statusList?: number[]
  ): Promise<Buffer>
}
