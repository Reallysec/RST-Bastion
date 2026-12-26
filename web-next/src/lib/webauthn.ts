// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// 通行密钥（WebAuthn）：服务端（go-webauthn）给出的参数里二进制字段是 base64url 字符串，
// 这里转换成 navigator.credentials 需要的 ArrayBuffer，并把浏览器返回的凭证转回 JSON 交给服务端校验。
// 只用浏览器原生 API，不依赖第三方库。

type Json = Record<string, unknown>

function fromB64u(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

function toB64u(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined
  const bytes = new Uint8Array(buf)
  let bin = ""
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

const withIds = (list: unknown) => (Array.isArray(list) ? list.map((c: Json) => ({ ...c, id: fromB64u(String(c.id)) })) : undefined)

export const passkeySupported = () => typeof window !== "undefined" && typeof window.PublicKeyCredential !== "undefined"

/** 浏览器拒绝或用户取消时的提示 */
export function passkeyError(e: unknown, fallback: string): string {
  if (e instanceof DOMException && (e.name === "NotAllowedError" || e.name === "AbortError")) return fallback
  return e instanceof Error ? e.message : fallback
}

/** 登记：options 是服务端返回的 { publicKey: … } */
export async function createPasskey(options: { publicKey: Json }): Promise<Json> {
  const pk = options.publicKey
  const user = pk.user as Json
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: fromB64u(String(pk.challenge)),
      user: {
        ...(user as unknown as PublicKeyCredentialUserEntity),
        id: fromB64u(String(user.id)),
      },
      excludeCredentials: withIds(pk.excludeCredentials) as PublicKeyCredentialDescriptor[] | undefined,
    },
  })) as PublicKeyCredential | null
  if (!cred) throw new Error("no credential")
  const r = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id,
    rawId: toB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: toB64u(r.clientDataJSON),
      attestationObject: toB64u(r.attestationObject),
      transports: typeof r.getTransports === "function" ? r.getTransports() : undefined,
    },
  }
}

/** 验证：options 是服务端返回的 { publicKey: … } */
export async function getPasskey(options: { publicKey: Json }): Promise<Json> {
  const pk = options.publicKey
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: fromB64u(String(pk.challenge)),
      allowCredentials: withIds(pk.allowCredentials) as PublicKeyCredentialDescriptor[] | undefined,
    },
  })) as PublicKeyCredential | null
  if (!cred) throw new Error("no credential")
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: toB64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: toB64u(r.clientDataJSON),
      authenticatorData: toB64u(r.authenticatorData),
      signature: toB64u(r.signature),
      userHandle: toB64u(r.userHandle),
    },
  }
}
