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
// Status words, their descriptions, response parsing and path serialization,
// adapted from @zondax/ledger-js 1.3.4 so that this package needs no
// transport library: the codes and messages are unchanged.

export const HARDENED = 0x80000000
export const LEDGER_DASHBOARD_CLA = 0xb0

export enum LedgerError {
  U2FUnknown = 1,
  U2FBadRequest = 2,
  U2FConfigurationUnsupported = 3,
  U2FDeviceIneligible = 4,
  U2FTimeout = 5,
  Timeout = 14,
  GpAuthFailed = 0x6300,
  PinRemainingAttempts = 0x63c0,
  ExecutionError = 0x6400,
  WrongLength = 0x6700,
  IncorrectLength = 0x6700,
  MissingCriticalParameter = 0x6800,
  ErrorDerivingKeys = 0x6802,
  EmptyBuffer = 0x6982,
  SecurityStatusNotSatisfied = 0x6982,
  OutputBufferTooSmall = 0x6983,
  DataIsInvalid = 0x6984,
  ConditionsOfUseNotSatisfied = 0x6985,
  CommandIncompatibleFileStructure = 0x6981,
  TransactionRejected = 0x6986,
  BadKeyHandle = 0x6a80,
  IncorrectData = 0x6a80,
  ReferencedDataNotFound = 0x6a88,
  NotEnoughMemorySpace = 0x6a84,
  FileAlreadyExists = 0x6a89,
  InvalidP1P2 = 0x6b00,
  IncorrectP1P2 = 0x6b00,
  InstructionNotSupported = 0x6d00,
  InsNotSupported = 0x6d00,
  UnknownApdu = 0x6d02,
  DeviceNotOnboarded = 0x6d07,
  DeviceNotOnboarded2 = 0x6611,
  CustomImageBootloader = 0x662f,
  CustomImageEmpty = 0x662e,
  AppDoesNotSeemToBeOpen = 0x6e01,
  ClaNotSupported = 0x6e00,
  Licensing = 0x6f42,
  UnknownError = 0x6f00,
  TechnicalProblem = 0x6f00,
  SignVerifyError = 0x6f01,
  Halted = 0x6faa,
  NoErrors = 0x9000,
  DeviceIsBusy = 0x9001,
  UnknownTransportError = 0xffff,
  AccessConditionNotFulfilled = 0x9804,
  AlgorithmNotSupported = 0x9484,
  CodeBlocked = 0x9840,
  CodeNotInitialized = 0x9802,
  ContradictionInvalidation = 0x9810,
  ContradictionSecretCodeStatus = 0x9808,
  InvalidKcv = 0x9485,
  InvalidOffset = 0x9402,
  LockedDevice = 0x5515,
  MaxValueReached = 0x9850,
  MemoryProblem = 0x9240,
  NoEfSelected = 0x9400,
  InconsistentFile = 0x9408,
  FileNotFound = 0x9404,
  UserRefusedOnDevice = 0x5501,
  NotEnoughSpace = 0x5102,
  GenericError = 0xffffffff,
}

export type ErrorDescriptions = Partial<Record<number, string>>

export const ERROR_DESCRIPTION: ErrorDescriptions = {
  [LedgerError.U2FUnknown]: 'U2F: Unknown',
  [LedgerError.U2FBadRequest]: 'U2F: Bad request',
  [LedgerError.U2FConfigurationUnsupported]: 'U2F: Configuration unsupported',
  [LedgerError.U2FDeviceIneligible]: 'U2F: Device Ineligible',
  [LedgerError.U2FTimeout]: 'U2F: Timeout',
  [LedgerError.Timeout]: 'Timeout',
  [LedgerError.NoErrors]: 'No errors',
  [LedgerError.DeviceIsBusy]: 'Device is busy',
  [LedgerError.ErrorDerivingKeys]: 'Error deriving keys',
  [LedgerError.ExecutionError]: 'Execution Error',
  [LedgerError.WrongLength]: 'Wrong Length',
  [LedgerError.EmptyBuffer]: 'Empty Buffer',
  [LedgerError.OutputBufferTooSmall]: 'Output buffer too small',
  [LedgerError.DataIsInvalid]: 'Data is invalid',
  [LedgerError.TransactionRejected]: 'Transaction rejected',
  [LedgerError.BadKeyHandle]: 'Bad key handle',
  [LedgerError.InvalidP1P2]: 'Invalid P1/P2',
  [LedgerError.InstructionNotSupported]: 'Instruction not supported',
  [LedgerError.AppDoesNotSeemToBeOpen]: 'App does not seem to be open',
  [LedgerError.UnknownError]: 'Unknown error',
  [LedgerError.SignVerifyError]: 'Sign/verify error',
  [LedgerError.UnknownTransportError]: 'Unknown transport error',
  [LedgerError.GpAuthFailed]: 'GP Authentication Failed',
  [LedgerError.PinRemainingAttempts]: 'PIN Remaining Attempts',
  [LedgerError.MissingCriticalParameter]: 'Missing Critical Parameter',
  [LedgerError.ConditionsOfUseNotSatisfied]: 'Conditions of Use Not Satisfied',
  [LedgerError.CommandIncompatibleFileStructure]:
    'Command Incompatible with File Structure',
  [LedgerError.ReferencedDataNotFound]: 'Referenced Data Not Found',
  [LedgerError.NotEnoughMemorySpace]: 'Not Enough Memory Space',
  [LedgerError.FileAlreadyExists]: 'File Already Exists',
  [LedgerError.UnknownApdu]: 'Unknown APDU',
  [LedgerError.DeviceNotOnboarded]: 'Device Not Onboarded',
  [LedgerError.DeviceNotOnboarded2]: 'Device Not Onboarded (Secondary)',
  [LedgerError.CustomImageBootloader]: 'Custom Image Bootloader Error',
  [LedgerError.CustomImageEmpty]: 'Custom Image Empty',
  [LedgerError.ClaNotSupported]: 'CLA Not Supported',
  [LedgerError.Licensing]: 'Licensing Error',
  [LedgerError.Halted]: 'Device Halted',
  [LedgerError.AccessConditionNotFulfilled]: 'Access Condition Not Fulfilled',
  [LedgerError.AlgorithmNotSupported]: 'Algorithm Not Supported',
  [LedgerError.CodeBlocked]: 'Code Blocked',
  [LedgerError.CodeNotInitialized]: 'Code Not Initialized',
  [LedgerError.ContradictionInvalidation]: 'Contradiction Invalidation',
  [LedgerError.ContradictionSecretCodeStatus]:
    'Contradiction with Secret Code Status',
  [LedgerError.InvalidKcv]: 'Invalid KCV',
  [LedgerError.InvalidOffset]: 'Invalid Offset',
  [LedgerError.LockedDevice]: 'Device Locked',
  [LedgerError.MaxValueReached]: 'Maximum Value Reached',
  [LedgerError.MemoryProblem]: 'Memory Problem',
  [LedgerError.NoEfSelected]: 'No EF Selected',
  [LedgerError.InconsistentFile]: 'Inconsistent File',
  [LedgerError.FileNotFound]: 'File Not Found',
  [LedgerError.UserRefusedOnDevice]: 'User Refused on Device',
  [LedgerError.NotEnoughSpace]: 'Not Enough Space',
  [LedgerError.GenericError]: 'Generic Error',
}

/**
 * Describes a status word. The common descriptions win over `custom`, so
 * an app can describe only codes of its own.
 */
export function errorCodeToString(
  returnCode: number,
  custom?: ErrorDescriptions
): string {
  return (
    ERROR_DESCRIPTION[returnCode] ??
    custom?.[returnCode] ??
    `Unknown Return Code: 0x${returnCode.toString(16).toUpperCase()}`
  )
}

/** A failure from the device or the transport, with its status word. */
export class ResponseError extends Error {
  errorMessage: string
  returnCode: number

  constructor(returnCode: number, errorMessage: string) {
    super(errorMessage)
    this.errorMessage = errorMessage
    this.returnCode = returnCode
  }

  static fromReturnCode(returnCode: number, custom?: ErrorDescriptions) {
    return new ResponseError(returnCode, errorCodeToString(returnCode, custom))
  }
}

/** A device answer's payload, read front to back. */
export class ResponsePayload {
  private readonly buffer: Buffer
  private readOffset = 0

  constructor(payload?: Buffer) {
    this.buffer = payload ? Buffer.from(payload) : Buffer.alloc(0)
  }

  /** Reads `length` bytes and moves past them. */
  readBytes(length: number): Buffer {
    if (this.readOffset + length > this.buffer.length) {
      throw new ResponseError(
        LedgerError.UnknownError,
        'Attempt to read beyond buffer length'
      )
    }
    const bytes = this.buffer.subarray(
      this.readOffset,
      this.readOffset + length
    )
    this.readOffset += length
    return bytes
  }

  /** A copy of the bytes not read yet. */
  getAvailableBuffer(): Buffer {
    return Buffer.from(this.buffer.subarray(this.readOffset))
  }

  /** A copy of the whole payload. */
  getCompleteBuffer(): Buffer {
    return Buffer.from(this.buffer)
  }

  /** How many bytes are left to read. */
  length(): number {
    return this.buffer.length - this.readOffset
  }
}

/**
 * Splits a device answer into payload and status word: resolves to the
 * payload on 0x9000, throws a ResponseError otherwise, with any text the
 * device sent added to the description.
 */
export function processResponse(
  responseRaw: Buffer,
  custom?: ErrorDescriptions
): ResponsePayload {
  if (responseRaw.length < 2) {
    throw ResponseError.fromReturnCode(LedgerError.EmptyBuffer)
  }
  const returnCode = responseRaw.readUInt16BE(responseRaw.length - 2)
  let errorMessage = errorCodeToString(returnCode, custom)
  const payload = responseRaw.subarray(0, responseRaw.length - 2)

  if (returnCode === LedgerError.NoErrors) {
    return new ResponsePayload(payload)
  }

  if (payload.length > 0) {
    const payloadString = payload.toString('utf8')
    if (!payloadString.includes(errorMessage)) {
      errorMessage += ` : ${payloadString}`
    } else {
      errorMessage = payloadString
    }
  }
  throw new ResponseError(returnCode, errorMessage)
}

function isDict(v: unknown): v is Record<string, unknown> {
  return (
    typeof v === 'object' &&
    v !== null &&
    !(v instanceof Array) &&
    !(v instanceof Date)
  )
}

/**
 * Turns anything a call threw into a ResponseError: a transport's status
 * error by its `statusCode`, a ResponseError as it is, anything else as an
 * unknown transport error.
 */
export function processErrorResponse(
  response: unknown,
  custom?: ErrorDescriptions
): ResponseError {
  if (isDict(response)) {
    if (Object.prototype.hasOwnProperty.call(response, 'statusCode')) {
      return ResponseError.fromReturnCode(response.statusCode as number, custom)
    }
    if (
      Object.prototype.hasOwnProperty.call(response, 'returnCode') &&
      Object.prototype.hasOwnProperty.call(response, 'errorMessage')
    ) {
      return response as unknown as ResponseError
    }
  }
  return ResponseError.fromReturnCode(LedgerError.UnknownTransportError)
}

/**
 * Serializes a derivation path such as "m/44'/283'/0'/0/0" into 4-byte
 * little-endian children. With `requiredPathLengths`, a path with another
 * number of children is refused.
 */
export function serializePath(
  path: string,
  requiredPathLengths?: number[]
): Buffer {
  if (typeof path !== 'string') {
    throw new ResponseError(
      LedgerError.GenericError,
      "Path should be a string (e.g \"m/44'/461'/5'/0/3\")"
    )
  }
  if (!path.startsWith('m/')) {
    throw new ResponseError(
      LedgerError.GenericError,
      'Path should start with "m/" (e.g "m/44\'/461\'/5\'/0/3")'
    )
  }

  const pathArray = path.split('/')
  pathArray.shift() // remove "m"

  if (
    requiredPathLengths &&
    requiredPathLengths.length > 0 &&
    !requiredPathLengths.includes(pathArray.length)
  ) {
    throw new ResponseError(
      LedgerError.GenericError,
      "Invalid path length. (e.g \"m/44'/5757'/5'/0/3\")"
    )
  }

  const buf = Buffer.alloc(4 * pathArray.length)
  pathArray.forEach((child, i) => {
    let value = 0
    if (child.endsWith("'")) {
      value += HARDENED
      child = child.slice(0, -1)
    }
    const numChild = Number(child)
    if (Number.isNaN(numChild)) {
      throw new ResponseError(
        LedgerError.GenericError,
        `Invalid path : ${child} is not a number. (e.g "m/44'/461'/5'/0/3")`
      )
    }
    if (numChild >= HARDENED) {
      throw new ResponseError(
        LedgerError.GenericError,
        'Incorrect child value (bigger or equal to 0x80000000)'
      )
    }
    value += numChild
    buf.writeUInt32LE(value, 4 * i)
  })
  return buf
}
