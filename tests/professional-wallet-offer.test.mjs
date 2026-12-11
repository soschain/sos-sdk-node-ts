// Flow contract: reuse shared synthetic fixtures. A signed profile proof is sent only to the
// configured tenant. Optional reviewed configurations add only their exact ID to
// the request. The tenant returns an offer under its own issuer URL. An external launch also
// binds the selected authorization server, configuration and opaque issuer state.
// Starting and checking a reviewed presentation uses the same tenant proof
// with a fresh request ID and limits the reply to a wallet link or status.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {randomBytes} from 'node:crypto'
import {createServer} from 'node:http'
import test from 'node:test'
import {REPOSITORY_SAFE_EXAMPLES as e} from 'sos-data-utils-ts/repository-privacy'
import {HealthcareActorRoles} from 'sos-data-utils-ts/healthcare-roles'
import * as sdk from '../dist/index.js'
import {getIndividualMemberIdentityVC} from 'sos-data-utils-ts/individual-smart'

const {prepareProfessionalWalletOffer} = sdk

test('starts and checks a reviewed presentation without transporting wallet contents', async t => {
  const route = {tenantId: e.tenantId, jurisdiction: 'CA-BC', sector: 'health-tech'}
  const profile = {clientId: e.resourceUuid, actorDid: `${e.didWeb}:employee`, role: HealthcareActorRoles.Paramedic}
  const credentialConfigurationId = 'FixtureReview-Case_1'
  const reference = randomBytes(32).toString('base64url')
  const clientId = 'x509_hash:' + randomBytes(32).toString('base64url')
  const verifierRequestOrigin = 'https://verifier.example'
  const requestUri = verifierRequestOrigin + '/wallet/request.jwt/presentation'
  const submissions = []
  const proofs = []
  let statusCode = 201
  let reply = {reference, clientId, requestUri, requestUriMethod: 'post', vp_token: 'verifier-private'}
  const server = createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    submissions.push({path: request.url, body: JSON.parse(body)})
    response.writeHead(statusCode, {'content-type': 'application/json'})
    response.end(JSON.stringify(reply))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const gatewayBaseUrl = `http://127.0.0.1:${server.address().port}`
  const wallet = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/identity/openid/wallet`
  const options = {gatewayBaseUrl, route, profile, credentialConfigurationId, verifierRequestOrigin, allowLoopbackHttp: true,
    credentialIssuer: gatewayBaseUrl.replace('http:', 'https:') + wallet,
    signPresentation: async ({clientId, payload}) => {
      assert.equal(clientId, profile.clientId)
      assert.equal(payload.aud, gatewayBaseUrl + wallet + '/_present')
      assert.equal(payload.vp.verifiableCredential[0].credentialSubject.id, profile.actorDid)
      proofs.push(payload.jti)
      return payload.jti
    },
  }
  const started = await sdk.startProfessionalWalletPresentation(options)
  const launch = new URL(started.launchUri)
  assert.deepEqual(Object.keys(started).sort(), ['launchUri', 'reference'])
  assert.equal(started.reference, reference)
  assert.equal(launch.protocol, 'haip-vp:')
  assert.deepEqual(Object.fromEntries(launch.searchParams), {
    client_id: clientId, request_uri: requestUri, request_uri_method: 'post',
  })
  assert.deepEqual(submissions[0], {path: wallet + '/_present', body: {
    client_id: profile.clientId, vp_token: proofs[0], credential_configuration_id: credentialConfigurationId,
  }})
  reply = {...reply, requestUri: 'https://untrusted.invalid/request'}
  await assert.rejects(sdk.startProfessionalWalletPresentation(options), /wallet presentation request/i)
  statusCode = 200
  for (const outcome of ['pending', 'verified', 'denied', 'failed']) {
    reply = {outcome, vp_token: 'private-proof', reason: 'private-information'}
    assert.deepEqual(await sdk.checkProfessionalWalletPresentation({...options, reference}), {outcome})
    assert.deepEqual(submissions.at(-1), {path: wallet + '/_present', body: {
      client_id: profile.clientId, vp_token: proofs.at(-1), credential_configuration_id: credentialConfigurationId, reference,
    }})
  }
  assert.equal(new Set(proofs).size, proofs.length)
  await assert.rejects(sdk.checkProfessionalWalletPresentation({...options, reference: 'foreign/path'}), /reference/i)
  reply = {outcome: 'success'}
  await assert.rejects(sdk.checkProfessionalWalletPresentation({...options, reference}), /wallet presentation result/i)
})

test('authorizes the professional profile at its tenant and accepts only an offer from that same tenant', async t => {
  const route = {tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care'}
  const profile = {clientId: e.resourceUuid, actorDid: `${e.didWeb}:employee`,
    role: HealthcareActorRoles.GeneralistMedicalPractitioner}
  const reference = randomBytes(32).toString('base64url')
  const proof = 'synthetic-signed-professional-proof'
  const calls = []
  let signatures = 0
  let accept = true
  let foreign = false
  const server = createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    calls.push({method: request.method, path: request.url, body: JSON.parse(body)})
    response.writeHead(accept ? 201 : 403, {'content-type': 'application/json'})
    response.end(JSON.stringify(foreign ? {...result, offerUri: result.offerUri.replace(e.tenantId, "other-tenant")} : result))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const gatewayBaseUrl = `http://127.0.0.1:${server.address().port}`
  const routePath = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/identity/openid/wallet/_authorize`
  const credentialIssuer = gatewayBaseUrl.replace('http:', 'https:') + routePath.replace(/\/_authorize$/u, '')
  const result = {offerUri: `${credentialIssuer}/credential-offers/${reference}`, transactionCode: '000001'}
  const options = {gatewayBaseUrl, route, profile, allowLoopbackHttp: true,
    signPresentation: async ({clientId, payload}) => {
      signatures += 1
      assert.equal(clientId, profile.clientId)
      assert.equal(payload.client_id, profile.clientId)
      assert.equal(payload.aud, gatewayBaseUrl + routePath)
      assert.equal(payload.vp.holder, profile.clientId)
      assert.equal(payload.vp.verifiableCredential[0].credentialSubject.id, profile.actorDid)
      assert.equal(payload.vp.verifiableCredential[0].credentialSubject.hasOccupation, profile.role)
      return proof
    },
    credentialIssuer,
  }
  await assert.rejects(prepareProfessionalWalletOffer({...options, allowLoopbackHttp: false}), /https/iu)
  assert.deepEqual(await prepareProfessionalWalletOffer(options), result)
  assert.deepEqual(calls, [{method: 'POST', path: routePath, body: {client_id: profile.clientId, vp_token: proof}}])
  // Mixed case and punctuation exercise exact transport independently of the client ID.
  const credentialConfigurationId = 'FixtureReview-Case_1'
  assert.deepEqual(await prepareProfessionalWalletOffer({...options, credentialConfigurationId}), result)
  assert.deepEqual(calls.at(-1), {method: 'POST', path: routePath,
    body: {client_id: profile.clientId, vp_token: proof, credential_configuration_id: credentialConfigurationId}})
  for (const invalid of ['', 'with space', 'other/issuer', 'a'.repeat(101), null]) {
    await assert.rejects(prepareProfessionalWalletOffer({...options, credentialConfigurationId: invalid}), /configuration/iu)
  }
  assert.equal(signatures, 2)
  assert.equal(calls.length, 2)
  foreign = true
  await assert.rejects(prepareProfessionalWalletOffer(options), /offer/iu)
  accept = false
  await assert.rejects(prepareProfessionalWalletOffer(options), /403/)
})

test('requests a proof of age for the unlocked member without sending evidence or age claims', async () => {
  const route = {tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care'}
  const profile = {clientId: e.resourceUuid, actorDid: `${e.didWeb}:member`,
    subjectDid: `${e.didWeb}:individual`, relationship: HealthcareActorRoles.Controller}
  const issuer = `${e.httpsBaseUrl}/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/identity/openid/wallet`
  const reference = randomBytes(32).toString('base64url')
  const result = {offerUri: `${issuer}/credential-offers/${reference}`, transactionCode: '000001'}
  const proof = 'synthetic-signed-individual-proof'
  const offer = await sdk.prepareIndividualAgeWalletOffer({
    gatewayBaseUrl: e.httpsBaseUrl, route, profile, credentialConfigurationId: e.resourceUuid,
    signPresentation: async ({clientId, payload}) => {
      assert.equal(clientId, profile.clientId)
      assert.equal(payload.aud, issuer + '/_authorize-proof-of-age')
      assert.deepEqual(payload.vp.verifiableCredential, [getIndividualMemberIdentityVC(profile)])
      return proof
    },
    fetch: async (url, request) => {
      assert.equal(url.href, issuer + '/_authorize-proof-of-age')
      assert.deepEqual(JSON.parse(request.body), {client_id: profile.clientId, vp_token: proof})
      return Response.json(result, {status: 201})
    },
  })
  assert.deepEqual(offer, result)
})

test('prepares an authorization-code launch only for the pinned tenant, configuration and server', async t => {
  const route = {tenantId: e.tenantId, jurisdiction: 'EU', sector: 'health-care'}
  const profile = {clientId: e.resourceUuid, actorDid: `${e.didWeb}:employee`,
    role: HealthcareActorRoles.GeneralistMedicalPractitioner}
  const credentialConfigurationId = 'FixtureReview-Case_1'
  const authorizationServerIssuer = e.httpsBaseUrl + '/authorization/realm'
  const state = randomBytes(32).toString('base64url')
  const requests = []
  let signatures = 0
  let reply
  const server = createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    requests.push({path: request.url, body: JSON.parse(body)})
    response.writeHead(201, {'content-type': 'application/json'})
    response.end(JSON.stringify(reply))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const gatewayBaseUrl = `http://127.0.0.1:${server.address().port}`
  const walletPath = `/${route.tenantId}/cds-${route.jurisdiction}/v1/${route.sector}/identity/openid/wallet`
  const credentialIssuer = gatewayBaseUrl.replace('http:', 'https:') + walletPath
  const credentialOffer = {credential_issuer: credentialIssuer,
    credential_configuration_ids: [credentialConfigurationId], grants: {
      authorization_code: {authorization_server: authorizationServerIssuer, issuer_state: state},
    }}
  const options = {gatewayBaseUrl, route, profile, credentialIssuer, credentialConfigurationId, authorizationServerIssuer,
    allowLoopbackHttp: true,
    signPresentation: async ({clientId, payload}) => {
      signatures += 1
      assert.equal(clientId, profile.clientId)
      assert.equal(payload.aud, gatewayBaseUrl + walletPath + '/_authorize')
      assert.equal(payload.vp.holder, profile.clientId)
      return 'synthetic-profile-proof'
    },
  }
  await assert.rejects(async () => sdk.prepareProfessionalWalletAuthorizationCodeOffer({...options,
    authorizationServerIssuer: 'http://untrusted.invalid'}), /authorization server/iu)
  assert.equal(signatures, 0)
  reply = {credentialOffer}
  const {launchUri} = await sdk.prepareProfessionalWalletAuthorizationCodeOffer(options)
  const launch = new URL(launchUri)
  assert.equal(launch.protocol, 'openid-credential-offer:')
  assert.deepEqual([...launch.searchParams.keys()], ['credential_offer'])
  assert.deepEqual(JSON.parse(launch.searchParams.get('credential_offer')), credentialOffer)
  assert.deepEqual(requests, [{path: walletPath + '/_authorize', body: {client_id: profile.clientId, vp_token: 'synthetic-profile-proof',
    credential_configuration_id: credentialConfigurationId, grant_type: 'authorization_code'}}])
  for (const altered of [
    {...credentialOffer, credential_issuer: e.httpsBaseUrl},
    {...credentialOffer, credential_configuration_ids: [credentialConfigurationId, 'unapproved']},
    {...credentialOffer, grants: {authorization_code: {authorization_server: credentialIssuer, issuer_state: state}}},
    {...credentialOffer, grants: {authorization_code: {authorization_server: authorizationServerIssuer}}},
    {...credentialOffer, grants: {...credentialOffer.grants, 'urn:ietf:params:oauth:grant-type:pre-authorized_code': {}}},
  ]) {
    reply = {credentialOffer: altered}
    await assert.rejects(sdk.prepareProfessionalWalletAuthorizationCodeOffer(options), /credential offer/iu)
  }
})
