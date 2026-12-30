import { randomUUID } from 'node:crypto'
import { buildDeviceObservationPublication, type DeviceObservationPublication } from 'sos-sdk-core-ts/device-observation-publication'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { AppInfo, PollOptions, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { RegisteredGatewayTransport, gatewayResponseEntries, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type Options = Readonly<{
  baseUrl: string
  route: RouteContext
  actorDid: string
  clientId: string
  bearerToken: string
  adapter: VerifiedGatewaySecureAdapter
  appInfo?: AppInfo
  pollOptions?: PollOptions
  requestTimeoutMs?: number
  fetchImpl?: typeof fetch
}>

const errorPrefix = 'registered_device_observation'
const didWeb = /^did:web:[^\s/?#]{1,1015}$/u

/** A provider grants publishing authority to the registered sender. The caller opens
 * that sender's verified signing adapter and obtains its scoped Gateway bearer. */
export function createRegisteredDeviceObservationPublisher(options: Options) {
  const { actorDid, adapter, appInfo, bearerToken, clientId, fetchImpl, pollOptions, requestTimeoutMs, route } = options
  const url = URL.parse(options.baseUrl)
  const loopback = url?.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !loopback) || url.username || url.password || url.search || url.hash
    || !didWeb.test(actorDid) || !didWeb.test(adapter.gatewayDid) || !clientId || /\s/u.test(clientId)
    || !/^[A-Za-z0-9._~+/=-]+$/u.test(bearerToken)) {
    throw new TypeError(`${errorPrefix}_invalid_binding`)
  }

  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(route.tenantId)
    || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(route.jurisdiction)
    || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(route.sector)) {
    throw new TypeError(`${errorPrefix}_invalid_route`)
  }

  const path = buildTenantResourceActionPath({
    ...route, version: 'v1', section: GatewayRouteSections.Individual, format: GatewayRouteFormats.FhirApi,
    resourceType: 'Communication', action: '_batch',
  })
  const denied = (status: number) => Object.assign(new Error(`${errorPrefix}_gateway_denied`), { status })
  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''), bearerToken, appInfo, fetchImpl, requestTimeoutMs,
    secureTransportAdapter: adapter, errorPrefix, submitError: denied,
  })

  return async (input: DeviceObservationPublication): Promise<void> => {
    const request = {
      type: 'application/didcomm-plain+json', iss: actorDid, aud: adapter.gatewayDid, client_id: clientId,
      thid: randomUUID(), jti: randomUUID(), body: buildDeviceObservationPublication(input),
    }
    const submitted = await transport.post(path, request)
    if (submitted.status !== 202) throw denied(submitted.status)
    const completed = await transport.poll(path, request, adapter.gatewayDid, pollOptions)
    const [entry, extra] = gatewayResponseEntries(completed.body)
    const receipt = entry?.response as { status?: unknown } | undefined
    if (completed.status !== 200 || entry?.id !== input.communicationId || extra || String(receipt?.status) !== '200') {
      throw new Error(`${errorPrefix}_receipt_invalid`)
    }
  }
}
