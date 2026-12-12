/** ******************************************************************************
 *  (c) 2018 - 2024 Zondax AG
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 ******************************************************************************* */
// The base of a Ledger app client, adapted from @zondax/ledger-js 1.3.4's
// BaseApp. It talks to the device through a LedgerTransport, which needs
// nothing but `send`, rather than @ledgerhq/hw-transport's class.
import {
  ErrorDescriptions,
  LEDGER_DASHBOARD_CLA,
  LedgerError,
  processErrorResponse,
  processResponse,
  ResponseError,
  ResponsePayload,
  serializePath,
} from './common'
import { LedgerTransport } from './transport'

export const PAYLOAD_TYPE = {
  INIT: 0x00,
  ADD: 0x01,
  LAST: 0x02,
}

export interface INSGeneric {
  GET_VERSION: number
  [name: string]: number
}

export interface BaseAppParams {
  cla: number
  ins: INSGeneric
  p1Values: Record<string, number>
  chunkSize: number
  /** Numbers of path children accepted; any when absent. */
  acceptedPathLengths?: number[]
  customAppErrorDescription?: ErrorDescriptions
}

export interface BaseVersion {
  testMode: boolean
  major: number
  minor: number
  patch: number
  deviceLocked: boolean
  targetId: string
}

export interface BaseAppInfo {
  appName: string
  appVersion: string
  flagLen: number
  flagsValue: number
  flagRecovery: boolean
  flagSignedMcuCode: boolean
  flagOnboarded: boolean
  flagPINValidated: boolean
}

export interface BaseDeviceInfo {
  targetId: string
  seVersion: string
  flag: string
  mcuVersion: string
}

export default class BaseApp {
  readonly transport: LedgerTransport
  readonly CLA: number
  readonly INS: INSGeneric
  readonly P1_VALUES: Record<string, number>
  readonly CHUNK_SIZE: number
  readonly REQUIRED_PATH_LENGTHS?: number[]
  readonly CUSTOM_APP_ERROR_DESCRIPTION?: ErrorDescriptions

  constructor(transport: LedgerTransport, params: BaseAppParams) {
    if (transport == null) {
      throw new Error('Transport has not been defined')
    }
    this.transport = transport
    this.CLA = params.cla
    this.INS = params.ins
    this.P1_VALUES = params.p1Values
    this.CHUNK_SIZE = params.chunkSize
    this.REQUIRED_PATH_LENGTHS = params.acceptedPathLengths
    this.CUSTOM_APP_ERROR_DESCRIPTION = params.customAppErrorDescription
  }

  serializePath(path: string): Buffer {
    return serializePath(path, this.REQUIRED_PATH_LENGTHS)
  }

  /** The serialized path, then the message in CHUNK_SIZE pieces. */
  prepareChunks(path: string, message: Buffer): Buffer[] {
    const chunks = this.messageToChunks(message)
    chunks.unshift(this.serializePath(path))
    return chunks
  }

  messageToChunks(message: Buffer): Buffer[] {
    const chunks: Buffer[] = []
    const messageBuffer = Buffer.from(message)
    for (let i = 0; i < messageBuffer.length; i += this.CHUNK_SIZE) {
      const end = Math.min(i + this.CHUNK_SIZE, messageBuffer.length)
      chunks.push(messageBuffer.subarray(i, end))
    }
    return chunks
  }

  /**
   * Sends one chunk of a multi-part payload. A transport failure is turned
   * into the same ResponseError a status word would give.
   */
  protected async sendGenericChunk(
    ins: number,
    p2: number,
    chunkIdx: number,
    chunkNum: number,
    chunk: Buffer
  ): Promise<ResponsePayload> {
    let payloadType = PAYLOAD_TYPE.ADD
    if (chunkIdx === 1) payloadType = PAYLOAD_TYPE.INIT
    if (chunkIdx === chunkNum) payloadType = PAYLOAD_TYPE.LAST

    const statusList = [
      LedgerError.NoErrors,
      LedgerError.DataIsInvalid,
      LedgerError.BadKeyHandle,
    ]
    try {
      const responseBuffer = await this.transport.send(
        this.CLA,
        ins,
        payloadType,
        p2,
        chunk,
        statusList
      )
      return processResponse(responseBuffer, this.CUSTOM_APP_ERROR_DESCRIPTION)
    } catch (e) {
      return processResponse(
        failureToResponse(e, LedgerError.UnknownTransportError),
        this.CUSTOM_APP_ERROR_DESCRIPTION
      )
    }
  }

  async signSendChunk(
    ins: number,
    chunkIdx: number,
    chunkNum: number,
    chunk: Buffer
  ): Promise<ResponsePayload> {
    return this.sendGenericChunk(ins, 0, chunkIdx, chunkNum, chunk)
  }

  async getVersion(): Promise<BaseVersion> {
    try {
      const responseBuffer = await this.transport.send(
        this.CLA,
        this.INS.GET_VERSION,
        0,
        0
      )
      const response = processResponse(
        responseBuffer,
        this.CUSTOM_APP_ERROR_DESCRIPTION
      )
      // test mode: 1 byte; major, minor, patch: 1, 2 or 4 bytes each;
      // device locked: 1 byte; target id: 4 bytes, optional.
      let testMode: boolean
      let major: number, minor: number, patch: number
      const length = response.length()
      if (length === 5 || length === 9) {
        testMode = response.readBytes(1).readUInt8() !== 0
        major = response.readBytes(1).readUInt8()
        minor = response.readBytes(1).readUInt8()
        patch = response.readBytes(1).readUInt8()
      } else if (length === 8 || length === 12) {
        testMode = response.readBytes(1).readUInt8() !== 0
        major = response.readBytes(2).readUInt16BE()
        minor = response.readBytes(2).readUInt16BE()
        patch = response.readBytes(2).readUInt16BE()
      } else if (length === 14 || length === 18) {
        testMode = response.readBytes(1).readUInt8() !== 0
        major = response.readBytes(4).readUInt32BE()
        minor = response.readBytes(4).readUInt32BE()
        patch = response.readBytes(4).readUInt32BE()
      } else {
        throw new ResponseError(
          LedgerError.TechnicalProblem,
          'Invalid response length'
        )
      }
      const deviceLocked = response.readBytes(1).readUInt8() === 1
      let targetId = ''
      if (response.length() >= 4) {
        targetId = response
          .readBytes(4)
          .readUInt32BE()
          .toString(16)
          .padStart(8, '0')
      }
      return { testMode, major, minor, patch, deviceLocked, targetId }
    } catch (error) {
      throw processErrorResponse(error)
    }
  }

  /** The open app's name, version and flags, from the dashboard's CLA. */
  async appInfo(): Promise<BaseAppInfo> {
    try {
      const responseBuffer = await this.transport.send(
        LEDGER_DASHBOARD_CLA,
        0x01,
        0,
        0
      )
      const response = processResponse(
        responseBuffer,
        this.CUSTOM_APP_ERROR_DESCRIPTION
      )
      const formatId = response.readBytes(1).readUInt8()
      if (formatId !== 1) {
        throw new ResponseError(
          LedgerError.TechnicalProblem,
          'Format ID not recognized'
        )
      }
      const appNameLen = response.readBytes(1).readUInt8()
      const appName = response.readBytes(appNameLen).toString('ascii')
      const appVersionLen = response.readBytes(1).readUInt8()
      const appVersion = response.readBytes(appVersionLen).toString('ascii')
      const flagLen = response.readBytes(1).readUInt8()
      const flagsValue = response.readBytes(flagLen).readUInt8()
      return {
        appName,
        appVersion,
        flagLen,
        flagsValue,
        flagRecovery: (flagsValue & 1) !== 0,
        flagSignedMcuCode: (flagsValue & 2) !== 0,
        flagOnboarded: (flagsValue & 4) !== 0,
        flagPINValidated: (flagsValue & 128) !== 0,
      }
    } catch (error) {
      throw processErrorResponse(error)
    }
  }

  /** The device's target id and firmware versions. */
  async deviceInfo(): Promise<BaseDeviceInfo> {
    try {
      const responseBuffer = await this.transport.send(
        0xe0,
        0x01,
        0,
        0,
        Buffer.from([]),
        [LedgerError.NoErrors, 0x6e00]
      )
      const response = processResponse(
        responseBuffer,
        this.CUSTOM_APP_ERROR_DESCRIPTION
      )
      const targetId = response.readBytes(4).toString('hex')
      const seVersionLen = response.readBytes(1).readUInt8()
      const seVersion = response.readBytes(seVersionLen).toString()
      const flagsLen = response.readBytes(1).readUInt8()
      const flag = response.readBytes(flagsLen).toString('hex')
      const mcuVersionLen = response.readBytes(1).readUInt8()
      let mcu = response.readBytes(mcuVersionLen)
      // Some firmware pads the MCU version with zeros.
      const firstZero = mcu.indexOf(0)
      if (firstZero !== -1) mcu = mcu.subarray(0, firstZero)
      return { targetId, seVersion, flag, mcuVersion: mcu.toString() }
    } catch (error) {
      throw processErrorResponse(error)
    }
  }
}

/**
 * A failed send as a device answer: the error's message as payload, then
 * its status word (`statusCode` from a transport, `returnCode` from a
 * ResponseError, else `fallback`), for processResponse to describe.
 */
export function failureToResponse(e: unknown, fallback: number): Buffer {
  const err = e as {
    statusCode?: number
    returnCode?: number
    message?: string
  }
  const statusCode = err?.statusCode || err?.returnCode || fallback
  const message = err?.message
  const sw = Buffer.alloc(2)
  sw.writeUInt16BE(statusCode, 0)
  return message && message.length > 0
    ? Buffer.concat([Buffer.from(message, 'utf8'), sw])
    : sw
}
