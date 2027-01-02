import {createHash,createPublicKey,randomBytes,randomUUID,verify} from 'node:crypto'
import {CryptographyService,type PublicJwk} from 'antifraud-data-utils-ts/cryptography'
import {ActorKinds} from 'antifraud-data-utils-ts/actor-kinds'
import {normalizeUuid} from 'antifraud-data-utils-ts/organization-identity'
import {CompositionAttesterModes,ResourceTypesFhirR4} from 'fhir-data-utils-ts'
import {ImagingStudyClaim} from 'fhir-data-utils-ts/claims'
import type {RegisteredProfileBinding,RegisteredProfileRecord,RegisteredProfileSessionRecord,RegisteredProfileAuthorizedSubject,RegisteredProfileAttester} from 'sos-data-utils-ts/registered-profile-contract'
import type {PollOptions} from 'sos-data-utils-ts/gateway-transport-contract'
import {buildScopeSmartCompositionAccess} from 'sos-data-utils-ts/consent-smart-scopes'
import {buildPersonalImagingStudyRegistration,buildPersonalImagingStudyScope,dicomStudyIdentifierPrefix,type PersonalImagingStudyRegistration} from 'sos-data-utils-ts/personal-imaging-study-contract'
import {GatewayRouteFormats,GatewayRouteSections} from 'sos-data-utils-ts/gateway-response-contract'
import {RegisteredProfileSessions,type RegisteredProfileSessionsOptions} from './registered-profile-sessions.js'
import {RegisteredGatewayTransport,createVerifiedGatewaySecureAdapter,gatewayResponseEntries} from './registered-gateway-transport.js'
import {openRegisteredCommunicationWallet} from './registered-communication-wallet.js'
import {SosGatewaySubjectDirectoryClient,type AuthorizedIndividualSubject,type AuthorizedSubjectVerifiedContact} from './subject-card-directory-client.js'
import type {RegisteredSmartTokenAlgorithm} from './registered-did-keys.js'
import {buildPatientDeviceObservationScope} from './registered-patient-device-scope.js'
import {prepareIndividualAgeWalletOffer} from './professional-wallet-offer.js'

export type RegisteredProfileAccessOptions=RegisteredProfileSessionsOptions&Readonly<{
 gateway:Readonly<{
  baseUrl:string
  providerDid:string
  responseIssuer:string
  resolveRecipientJwk:(did:string)=>Promise<Readonly<Record<string,unknown>>>
  resolveGatewaySigningJwk:(did:string)=>Promise<PublicJwk>
  /** Host-selected SMART method/algorithm; never inferred from token headers. */
  smartTokenVerification:Readonly<{algorithm:RegisteredSmartTokenAlgorithm;resolveSigningJwk:(providerDid:string)=>Promise<PublicJwk>}>
 }>
 fetchImpl?:typeof fetch
 pollOptions?:PollOptions
}>
type SessionInput=RegisteredProfileBinding&Readonly<{sessionId:string}>
type AuthInput=SessionInput&Readonly<{idToken:string}>
type Session=RegisteredProfileSessionRecord&{
 id:string
 personalImagingGrant?:Readonly<{subjectDid:string;sealedToken:string;expiresAt:number}>
}
type Profile=RegisteredProfileRecord&{id:string}
export type RegisteredProfileView=Omit<RegisteredProfileRecord,'protectedWalletSeed'|'protectedVpToken'|'failedUnlocks'|'lockedUntil'|'allowedSubjectDids'>&Readonly<{allowedSubjectDids:readonly string[]}>

/** The selected SMART context names its attester through the public owning contract. */
export type RegisteredProfileSelectedSession=Pick<Awaited<ReturnType<RegisteredProfileAccess['resolveActorSession']>>,
 'sessionId'|'profile'|'secureTransportAdapter'|'confidentialStorageAdapter'>&{
 subjectDid:string;selectedSubjectDid:string;actorMode:RegisteredProfileRecord['actorMode'];scopes:string[];accessToken:string
 attester?:RegisteredProfileAttester
}
type Opened=Awaited<ReturnType<RegisteredProfileSessions['resolve']>>
const denied=()=>new Error('registered_profile_access_binding_denied')
const changed=()=>new Error('registered_profile_access_changed_or_revoked')
function record(value:unknown):Record<string,unknown>{
 if(!value||typeof value!=='object'||Array.isArray(value))throw denied()
 const result:Record<string,unknown>=Object.create(null)
 for(const [name,descriptor] of Object.entries(Object.getOwnPropertyDescriptors(value))){if(!('value' in descriptor))throw denied();result[name]=descriptor.value}
 return result
}
function text(value:unknown):string{
 if(typeof value!=='string'||!value||value.trim()!==value||value.length>65536)throw denied()
 return value
}
const equal=(a:unknown,b:unknown)=>JSON.stringify(a)===JSON.stringify(b)
function scope(value:string,subject:string){
 const question=value.indexOf('?'),head=value.slice(0,question),query=new URLSearchParams(value.slice(question+1))
 const keys=[...query.keys()]
 if(question<0||!/^organization\/Composition\.(r|rs|cruds)$/u.test(head)||query.get('subject')!==subject||keys.some(key=>key!=='subject'&&key!=='section')||new Set(keys).size!==keys.length)throw denied()
 const sections=(query.get('section')??'').split(',').filter(Boolean)
 if(!sections.length||new Set(sections).size!==sections.length)throw denied()
 return {head,sections}
}

/**
 * Host-only registered individual-controller and existing-member use case. Directory discovery is
 * not Consent: only a separately verified SMART grant can populate a selected
 * clinical session. Authentication/contact verification remain host duties.
 */
export class RegisteredProfileAccess{
 private readonly sessions:RegisteredProfileSessions
 private readonly options:RegisteredProfileAccessOptions
 private readonly baseUrl:string
 private readonly crypto=new CryptographyService({getRandomBytes:async n=>randomBytes(n),digestString:async(value,algorithm)=>createHash(algorithm.replaceAll('-','').toLowerCase()).update(value,'utf8').digest('hex'),randomUUID})
 constructor(options:RegisteredProfileAccessOptions){
  const gateway={...options.gateway,smartTokenVerification:Object.freeze({...options.gateway.smartTokenVerification})},url=new URL(gateway.baseUrl)
  if((url.protocol!=='https:'&&!(url.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(url.hostname)))||url.username||url.password||url.search||url.hash)throw denied()
  if(!text(gateway.providerDid).startsWith('did:web:')||gateway.responseIssuer!==gateway.providerDid)throw denied()
  if(!['ES384','ES256','ML-DSA-44','ML-DSA-65','ML-DSA-87'].includes(gateway.smartTokenVerification.algorithm)||typeof gateway.smartTokenVerification.resolveSigningJwk!=='function')throw denied()
  this.baseUrl=url.href.replace(/\/+$/u,'')
  this.options={...options,collections:Object.freeze({...options.collections}),gateway:Object.freeze(gateway),pollOptions:Object.freeze({...options.pollOptions})}
  this.sessions=new RegisteredProfileSessions(this.options)
 }
 private now(){const value=this.options.now?.()??new Date();if(!Number.isFinite(value.getTime()))throw denied();return value}
 private route(binding:Pick<RegisteredProfileBinding,'providerDid'|'routeContext'>):string{
  if(binding.providerDid!==this.options.gateway.providerDid)throw denied()
  const {tenantId,jurisdiction,sector}=binding.routeContext
  if(!/^[-a-zA-Z0-9]+$/u.test(tenantId)||!/^\p{L}{2}(?:-[A-Za-z0-9]{1,3})?$/u.test(jurisdiction)||!/^[-a-z0-9]+$/u.test(sector))throw denied()
  return `/${tenantId}/cds-${jurisdiction}/v1/${sector}`
 }
 private supported(profile:RegisteredProfileRecord):boolean{
  return (profile.actorKind===ActorKinds.IndividualController&&['self','controller'].includes(profile.actorMode))
   ||(profile.actorKind===ActorKinds.IndividualMember&&profile.actorMode==='member'&&!!profile.protectedVpToken)
 }
 private admit(profile:RegisteredProfileRecord){
  if(!this.supported(profile))throw denied()
  text(profile.clientId)
 }
 private profileView(profile:Profile,session?:Session):RegisteredProfileView{
  // Never let a base profile's relationship override this card's assignment.
  // Select public fields explicitly so host-only extension fields in a vault
  // row cannot escape along with the two known protected envelopes.
  const publicProfile:RegisteredProfileView={ownerId:profile.ownerId,profileId:profile.profileId,actorDid:profile.actorDid,providerDid:profile.providerDid,routeContext:profile.routeContext,
   actorKind:profile.actorKind,actorMode:session?.actorMode??profile.actorMode,profileDid:profile.profileDid,allowedSubjectDids:profile.allowedSubjectDids,
   clientId:profile.clientId,deviceDid:profile.deviceDid,publicJwks:profile.publicJwks,createdAt:profile.createdAt,updatedAt:profile.updatedAt,
   walletKeyDerivationId:profile.walletKeyDerivationId,clientInstanceId:profile.clientInstanceId,storagePublicJwk:profile.storagePublicJwk,
   confidentialStorageProfile:profile.confidentialStorageProfile,clinicalCreatorBinding:profile.clinicalCreatorBinding,tenantIssuer:profile.tenantIssuer,credentialRevision:profile.credentialRevision,
   ...(session?.attester?{attester:session.attester}:{})}
  const view=structuredClone(publicProfile)
  return Object.freeze({...view,allowedSubjectDids:Object.freeze([...view.allowedSubjectDids])})
 }
 async listProfiles(input:Pick<RegisteredProfileBinding,'ownerId'|'providerDid'|'routeContext'>):Promise<Omit<RegisteredProfileView,'publicJwks'|'storagePublicJwk'>[]>{
  this.route(input);text(input.ownerId)
  const rows=await this.options.vault.query<Profile>(this.options.collections.profiles,{where:[{attribute:'ownerId',equals:input.ownerId},{attribute:'providerDid',equals:input.providerDid}]})
  return rows.flatMap(profile=>{
   if(profile.ownerId!==input.ownerId||profile.providerDid!==input.providerDid)throw denied()
   if(!equal(profile.routeContext,input.routeContext)||!this.supported(profile))return []
   this.admit(profile)
   const {publicJwks:_keys,storagePublicJwk:_storage,...metadata}=this.profileView(profile)
   return [metadata]
  })
 }
 async unlockActorProfile(input:RegisteredProfileBinding&Readonly<{pin:string}>){
  this.route(input)
  // Admission precedes PIN/session mutations, while custody repeats exact
  // owner/provider/route binding under its own transaction.
  const profile=await this.options.vault.get<Profile>(this.options.collections.profiles,input.profileId)
  if(!profile)throw denied()
  this.admit(profile)
  const opened=await this.sessions.unlock(input)
  return this.resolveActorSession({...input,sessionId:opened.session.sessionId})
 }
 private async opened(input:SessionInput){
  this.route(input)
  const opened=await this.sessions.resolve(input,text(input.sessionId))
  this.admit(opened.profile)
  return opened
 }
 async resolveActorSession(input:SessionInput){
  const opened=await this.opened(input)
  return {sessionId:opened.session.sessionId,profile:this.profileView(opened.profile,opened.session),profileId:opened.profile.profileId,actorDid:opened.profile.actorDid,authorizedSubjectDids:[...(opened.session.authorizedSubjectDids??[])],expiresAt:opened.session.expiresAt,...await this.capabilities(input,opened)}
 }
 async lock(binding:RegisteredProfileBinding,sessionId:string){this.route(binding);await this.sessions.lock(binding,sessionId)}
 private async communication(input:SessionInput,opened:Opened){
  const seed=await this.options.sealer.unseal(opened.session.sealedUnlockedWalletSeed,`${input.sessionId}:unlocked-wallet-seed`)
  const communication=await openRegisteredCommunicationWallet({walletKeyDerivationId:opened.profile.walletKeyDerivationId||opened.profile.profileId,unlockedWalletSeed:seed,registeredPublicJwks:opened.profile.publicJwks,resolveRecipientJwk:this.options.gateway.resolveRecipientJwk})
  return createVerifiedGatewaySecureAdapter({gatewayDid:this.options.gateway.providerDid,
   pack:message=>communication.wallet.packForRecipientWithContext({...message,iss:opened.profile.actorDid,client_id:opened.profile.clientId},this.options.gateway.providerDid,{context:communication.context}),
   decrypt:packed=>communication.wallet.unpackWithContext(packed,{context:communication.context}),
   resolveGatewaySigningJwk:this.options.gateway.resolveGatewaySigningJwk,errorPrefix:'registered_profile_access'})
 }
 private async transport(input:AuthInput,opened:Opened){
  return new RegisteredGatewayTransport({baseUrl:this.baseUrl,bearerToken:text(input.idToken),fetchImpl:this.options.fetchImpl,secureTransportAdapter:await this.communication(input,opened),errorPrefix:'registered_profile_access',submitError:(status)=>new Error(`registered_profile_access_gateway_denied:${status}`)})
 }
 private async capabilities(input:SessionInput,opened:Opened,tokenExpiry?:number){
  const adapter=await this.communication(input,opened),threads=new Set<string>()
  const guard=async()=>{
   if(tokenExpiry!==undefined&&Math.floor(this.now().getTime()/1000)>=tokenExpiry)throw new Error('registered_profile_access_token_expired')
   await this.commit(opened)
  }
  return {
   secureTransportAdapter:Object.freeze({
    pack:async(message:Record<string,unknown>):Promise<string>=>{
     await guard();const snapshot=structuredClone(record(message)),thread=text(snapshot.thid)
     const packed=await adapter.pack(snapshot);await guard();threads.add(thread);return packed
    },
    unpack:async(packed:string):Promise<unknown>=>{
     await guard();const response=record(await adapter.unpackVerified(text(packed)))
     if(response.iss!==this.options.gateway.responseIssuer||response.aud!==opened.profile.actorDid||typeof response.thid!=='string'||!threads.has(response.thid))throw denied()
     await guard();threads.delete(response.thid);return response
    },
   }),
   confidentialStorageAdapter:Object.freeze({
    protect:async<T extends Readonly<{content:unknown}>>(document:T)=>{await guard();const result=await opened.custody.confidentialStorageAdapter.protect(document);await guard();return result},
    unprotect:async<T extends Readonly<{jwe:unknown}>>(document:T)=>{await guard();const result=await opened.custody.confidentialStorageAdapter.unprotect(document);await guard();return result},
   }),
  }
 }
 private message(opened:Opened,body:Readonly<Record<string,unknown>>,audience:string){
  const thid=randomUUID()
  return {thid,jti:thid,iss:opened.profile.actorDid,aud:audience,client_id:opened.profile.clientId,body}
 }
 private async commit(opened:Opened,updated?:Session,updatedProfile?:Profile):Promise<void>{
  // All reads precede any write. Exact snapshots cover PIN rewrap, lock,
  // concurrent directory/selection changes, route reassignment and expiry.
  await this.options.vault.runTransaction(async port=>{
   const profile=await port.get<Profile>(this.options.collections.profiles,opened.profile.id)
   const session=await port.get<Session>(this.options.collections.sessions,opened.session.id)
   if(!profile||!session||!equal(profile,opened.profile)||!equal(session,opened.session)||Date.parse(session.expiresAt)<=this.now().getTime())throw changed()
   if(updatedProfile)await port.put(this.options.collections.profiles,updatedProfile)
   if(updated)await port.put(this.options.collections.sessions,updated)
  })
 }
 private async queryAuthorizedSubjects(input:AuthInput&Readonly<{verifiedContact:AuthorizedSubjectVerifiedContact}>,opened:Opened){
  const verifiedContact=structuredClone(input.verifiedContact),transport=await this.transport(input,opened)
  await this.commit(opened)
  const directory=new SosGatewaySubjectDirectoryClient({baseUrl:this.baseUrl,registeredExchange:async(path,payload,poll)=>{
   const result=await transport.exchange(path,this.message(opened,record(payload.body),opened.profile.providerDid),this.options.gateway.responseIssuer,poll??this.options.pollOptions)
   return result.poll
  }})
  return directory.listAuthorizedIndividualSubjects(opened.profile.routeContext,{verifiedContact,expectedProviderDid:opened.profile.providerDid,pollOptions:this.options.pollOptions})
 }
 /** Read the current signed directory without clearing a selected SMART context or persisting discoveries. */
 async readAuthorizedSubjects(input:AuthInput&Readonly<{verifiedContact:AuthorizedSubjectVerifiedContact}>):Promise<readonly AuthorizedIndividualSubject[]>{
  const opened=await this.opened(input),subjects=await this.queryAuthorizedSubjects(input,opened)
  await this.commit(opened)
  return subjects
 }
 /** Uses the current signed directory and the sealed registered device lease. */
 async requestProofOfAgeOffer(input:AuthInput&Readonly<{
  verifiedContact:AuthorizedSubjectVerifiedContact;subjectDid:string;credentialIssuer?:string;allowLoopbackHttp?:boolean
 }>){
  const opened=await this.opened(input)
  const subjectDid=text(input.subjectDid)
  const subjects=await this.queryAuthorizedSubjects(input,opened)
  const subject=subjects.find(candidate=>candidate.subjectDid===subjectDid)
  if(!subject?.role)throw denied()
  await this.commit(opened)
  const offer=await prepareIndividualAgeWalletOffer({
   gatewayBaseUrl:this.baseUrl,
   route:opened.profile.routeContext,
   profile:{clientId:opened.profile.clientId,actorDid:opened.profile.actorDid,
    subjectDid:text(subject.subjectClaims['org.schema.Organization.did']),relationship:subject.role},
   signPresentation:opened.custody.signActorPresentationJws,
   credentialIssuer:input.credentialIssuer,allowLoopbackHttp:input.allowLoopbackHttp,fetch:this.options.fetchImpl,
  })
  await this.commit(opened)
  return offer
 }
 async refreshAuthorizedSubjects(input:AuthInput&Readonly<{verifiedContact:AuthorizedSubjectVerifiedContact}>){
  const opened=await this.opened(input),subjects=await this.queryAuthorizedSubjects(input,opened)
  const assignments:RegisteredProfileAuthorizedSubject[]=subjects.map(subject=>{
   const role=(subject.role??'').trim().toUpperCase().split(/[|/#:]/u).at(-1)
   let reference=subject.relatedPersonId
   if(reference){
    const hex=normalizeUuid(reference)
    if(hex)reference=`urn:uuid:${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`
    if(!/^(?:urn:|https?:\/\/)/iu.test(reference))throw denied()
   }
   return {subjectDid:subject.subjectDid,transportSubjectDid:text(subject.subjectClaims['org.schema.Organization.did']),actorMode:role==='ONESELF'?'self':role==='RESPRSN'?'controller':'member',...(reference?{attester:{mode:CompositionAttesterModes.Personal,party:{reference}}}:{})}
  })
  const {subjectDid:_subject,selectedSubjectDid:_selected,sealedAccessToken:_token,attester:_attester,actorMode:_mode,...rest}=opened.session
  const authorizedSubjectDids=assignments.map(subject=>subject.subjectDid)
  const bySubject = (left: RegisteredProfileAuthorizedSubject, right: RegisteredProfileAuthorizedSubject) =>
    left.subjectDid.localeCompare(right.subjectDid)
  const currentSubjectDids = [...authorizedSubjectDids].sort()
  const assignmentsUnchanged = equal([...assignments].sort(bySubject), [...(rest.authorizedSubjects ?? [])].sort(bySubject))
    && equal(currentSubjectDids, [...(rest.authorizedSubjectDids ?? [])].sort())
    && equal(currentSubjectDids, [...opened.profile.allowedSubjectDids].sort())

  // Fresh directory evidence confirms the existing authority. Preserve the
  // sealed selection only while its independently verified SMART grant is valid.
  if (assignmentsUnchanged && _token && await this.readSelectedGrant(opened).then(() => true, () => false)) {
    await this.commit(opened)
    return { session: await this.resolveActorSession(input), subjects }
  }
  await this.commit(opened,{...rest,authorizedSubjects:assignments,authorizedSubjectDids,scopes:[]},{...opened.profile,allowedSubjectDids:authorizedSubjectDids,updatedAt:this.now().toISOString()})
  return {session:await this.resolveActorSession(input),subjects}
 }
 private async token(compact:string,opened:Opened,patient:string,requested:readonly string[],body:Record<string,unknown>,exactScope=false){
  const parts=text(compact).split('.')
  if(parts.length!==3||parts.some(part=>!part||!/^[A-Za-z0-9_-]+$/u.test(part)))throw denied()
  const policy=this.options.gateway.smartTokenVerification
  const header=record(JSON.parse(Buffer.from(parts[0]!,'base64url').toString('utf8'))),key=await policy.resolveSigningJwk(this.options.gateway.providerDid),publicKey=record(key)
  if(['d','k','dBytes','privBytes','priv','privateKey','secretKeyBytes'].some(field=>field in publicKey)||publicKey.use!==undefined&&publicKey.use!=='sig'||header.alg!==policy.algorithm||publicKey.alg!==policy.algorithm||header.kid!==publicKey.kid||typeof publicKey.kid!=='string'||!publicKey.kid)throw denied()
  if(policy.algorithm==='ES384'||policy.algorithm==='ES256'){
   const curve=policy.algorithm==='ES384'?'P-384':'P-256',size=policy.algorithm==='ES384'?48:32
   if(publicKey.kty!=='EC'||publicKey.crv!==curve)throw denied()
   for(const field of ['x','y']){const value=text(publicKey[field]);if(Buffer.from(value,'base64url').length!==size||Buffer.from(value,'base64url').toString('base64url')!==value)throw denied()}
   const ec=createPublicKey({key:{kty:'EC',crv:curve,x:text(publicKey.x),y:text(publicKey.y)},format:'jwk'})
   if(!verify(policy.algorithm==='ES384'?'sha384':'sha256',Buffer.from(`${parts[0]}.${parts[1]}`,'ascii'),{key:ec,dsaEncoding:'ieee-p1363'},Buffer.from(parts[2]!,'base64url')))throw denied()
  }else if(key.kty!=='AKP'||key.alg!==policy.algorithm||!await this.crypto.verifyJws(compact,key))throw denied()
  const claims=record(JSON.parse(Buffer.from(parts[1]!,'base64url').toString('utf8'))),now=Math.floor(this.now().getTime()/1000)
  text(claims.jti)
  if(claims.iss!==opened.profile.providerDid||claims.aud!==opened.profile.providerDid||claims.sub!==opened.profile.actorDid||!Number.isSafeInteger(claims.exp)||Number(claims.exp)<=now)throw new Error('registered_profile_access_token_expired_or_binding_invalid')
  if(!Number.isSafeInteger(claims.iat)||Number(claims.iat)>now||(claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||Number(claims.nbf)>now)))throw denied()
  if(body.subject!==patient||body.token_type!=='Bearer'||typeof body.scope!=='string'||claims.scope!==body.scope)throw denied()
  const grants=body.scope.split(/\s+/u).filter(Boolean)
  if(!grants.length||new Set(grants).size!==grants.length||grants.join(' ')!==body.scope)throw denied()
  if(exactScope){
   if(body.scope!==requested.join(' ')||claims.client_id!==opened.profile.clientId
    ||claims.emergency===true||claims.break_glass_incident_id!==undefined)throw denied()
   return {claims,scopes:grants}
  }
  for(const grant of grants){const actual=scope(grant,patient);if(!requested.some(value=>{const allowed=scope(value,patient),actions=allowed.head.split('.')[1]!,grantedActions=actual.head.split('.')[1]!;return [...grantedActions].every(action=>actions.includes(action))&&actual.sections.every(section=>allowed.sections.includes('*')||allowed.sections.includes(section))}))throw denied()}
  return {claims,scopes:grants}
 }
 async selectAuthorizedSubject(input:AuthInput&Readonly<{subjectDid:string;scopes:readonly string[]}>):Promise<RegisteredProfileSelectedSession>{
  const opened=await this.opened(input),assignment=opened.session.authorizedSubjects?.find(subject=>subject.subjectDid===input.subjectDid)
  if(!assignment?.transportSubjectDid||!opened.session.authorizedSubjectDids?.includes(input.subjectDid))throw denied()
  const patient=assignment.transportSubjectDid
  if(!Array.isArray(input.scopes)||!input.scopes.length)throw denied()
  const requested=input.scopes.map(value=>{const parsed=scope(text(value),input.subjectDid);return buildScopeSmartCompositionAccess({subjectDid:patient,sections:parsed.sections,accessVerb:parsed.head.endsWith('.cruds')?'cruds':parsed.head.endsWith('.rs')?'rs':'r'})})
  const {accessToken,scopes:grantedScopes}=await this.requestSubjectGrant(input,opened,assignment,requested)
  const sealedAccessToken=await this.options.sealer.seal(accessToken,`${input.sessionId}:access-token`)
  const {attester:_oldAttester,personalImagingGrant:_oldImagingGrant,...rest}=opened.session as Session
  const updated={...rest,subjectDid:patient,selectedSubjectDid:input.subjectDid,scopes:grantedScopes,sealedAccessToken,actorMode:assignment.actorMode,...(assignment.attester?{attester:assignment.attester}:{})}
  await this.commit(opened,updated)
  return this.resolveSession(input)
 }
 private imagingSelection(opened:Opened,publicSubjectDid:string) {
  const session=opened.session as Session
  const assignment=session.authorizedSubjects?.find(subject=>subject.subjectDid===publicSubjectDid)
  const subjectDid=assignment?.transportSubjectDid
  if(!assignment||!subjectDid||!session.authorizedSubjectDids?.includes(publicSubjectDid)
   ||session.selectedSubjectDid!==publicSubjectDid||session.subjectDid!==subjectDid
   ||opened.profile.actorKind!==ActorKinds.IndividualController||!['self','controller'].includes(assignment.actorMode))throw denied()
  return {session,assignment,subjectDid}
 }
 /** Opens a narrow imaging grant for the selected first-party controller without changing the clinical grant. */
 async requestPersonalImagingStudyAccess(input:AuthInput&Readonly<{subjectDid:string}>){
  const opened=await this.opened(input)
  const {session,assignment,subjectDid}=this.imagingSelection(opened,input.subjectDid)
  const scope=buildPersonalImagingStudyScope(subjectDid)
  const aad=JSON.stringify([input.sessionId,'personal-imaging-study',subjectDid])
  const openCached=async(owner:Opened,cached:NonNullable<Session['personalImagingGrant']>)=>{
   const accessToken=text(await this.options.sealer.unseal(cached.sealedToken,aad))
   await this.commit(owner)
   return {accessToken,subjectDid,scope}
  }
  const usable=(cached:Session['personalImagingGrant']):cached is NonNullable<Session['personalImagingGrant']>=>
   cached?.subjectDid===subjectDid&&cached.expiresAt>Math.floor(this.now().getTime()/1000)+10
  const cached=session.personalImagingGrant
  if(usable(cached))return openCached(opened,cached)
  const {accessToken,expiresAt}=await this.requestSubjectGrant(input,opened,assignment,[scope],true)
  const sealedToken=await this.options.sealer.seal(accessToken,aad)
  try {
   await this.commit(opened,{...session,personalImagingGrant:{subjectDid,sealedToken,expiresAt}})
  } catch(error) {
   if(!(error instanceof Error)||error.message!==changed().message)throw error
   const current=await this.opened(input)
   const selection=this.imagingSelection(current,input.subjectDid)
   const concurrent=selection.session.personalImagingGrant
   if(selection.subjectDid!==subjectDid||!usable(concurrent))throw error
   return openCached(current,concurrent)
  }
  return {accessToken,subjectDid,scope}
 }

 async registerPersonalImagingStudies(input:AuthInput&Readonly<{
  subjectDid:string;studies:readonly PersonalImagingStudyRegistration[]
 }>){
  const grant=await this.requestPersonalImagingStudyAccess(input)
  const opened=await this.opened(input)
  if(this.imagingSelection(opened,input.subjectDid).subjectDid!==grant.subjectDid)throw denied()
  const operationId=randomUUID()
  const body=buildPersonalImagingStudyRegistration({operationId,subjectDid:grant.subjectDid,studies:input.studies})
  const path=`${this.route(input)}/${GatewayRouteSections.Individual}/${GatewayRouteFormats.FhirApi}/${ResourceTypesFhirR4.Communication}/_batch`
  const message={iss:opened.profile.actorDid,aud:this.options.gateway.providerDid,thid:operationId,jti:operationId,body}
  const result=await(await this.transport(input,opened)).exchange(path,message,this.options.gateway.responseIssuer,this.options.pollOptions,grant.accessToken)
  const entries=gatewayResponseEntries(result.poll.body)
  if(entries.length!==input.studies.length)throw denied()
  const receipts=input.studies.map(({id,studyUid})=>{
   const matches=entries.filter(entry=>record(entry.resource).id===id)
   if(matches.length!==1||Number(record(matches[0].response).status)!==200)throw denied()
   const resource=record(matches[0].resource)
   const claims=record(record(resource.meta).claims)
   if(resource.resourceType!==ResourceTypesFhirR4.ImagingStudy
    ||claims[ImagingStudyClaim.Identifier]!==`${dicomStudyIdentifierPrefix}${studyUid}`)throw denied()
   return resource
  })
  if(this.imagingSelection(await this.opened(input),input.subjectDid).subjectDid!==grant.subjectDid)throw denied()
  return receipts
 }
 /** Issue a one-shot grant for the device on the selected card without replacing its clinical session. */
 async requestPatientDeviceObservationAccess(input:AuthInput&Readonly<{subjectDid:string;deviceReference:string}>){
  return this.requestDeviceObservationGrant(input,'read')
 }
 async requestPatientDeviceObservationWithdrawal(input:AuthInput&Readonly<{subjectDid:string;deviceReference:string}>){
  return this.requestDeviceObservationGrant(input,'withdraw')
 }
 private async requestDeviceObservationGrant(input:AuthInput&Readonly<{subjectDid:string;deviceReference:string}>,operation:'read'|'withdraw'){
  const opened=await this.opened(input)
  const assignment=opened.session.authorizedSubjects?.find(subject=>subject.subjectDid===input.subjectDid)
  if(!assignment?.transportSubjectDid||!opened.session.authorizedSubjectDids?.includes(input.subjectDid)
    ||opened.session.selectedSubjectDid!==input.subjectDid||opened.session.subjectDid!==assignment.transportSubjectDid
    ||!['self','controller'].includes(assignment.actorMode))throw denied()
  const subjectDid=assignment.transportSubjectDid
  const scope=buildPatientDeviceObservationScope(subjectDid,input.deviceReference,denied,operation)
  const {accessToken}=await this.requestSubjectGrant(input,opened,assignment,[scope],true)
  await this.commit(opened)
  return {accessToken,subjectDid,scope}
 }
 private async requestSubjectGrant(input:AuthInput,opened:Opened,assignment:RegisteredProfileAuthorizedSubject,requested:readonly string[],exactScope=false){
  const patient=assignment.transportSubjectDid
  let memberVp:string|undefined
  if(opened.profile.actorKind===ActorKinds.IndividualMember){
   if(assignment.actorMode!=='member'||!opened.profile.protectedVpToken||!opened.session.sealedUnlockedVpToken)throw denied()
   memberVp=text(await this.options.sealer.unseal(opened.session.sealedUnlockedVpToken,`${input.sessionId}:unlocked-vp-token`))
  }
  const path=`${this.route(input)}/identity/openid/smart/token`,audience=`${this.baseUrl}${path}`,operation=randomUUID()
  const assertion=await opened.custody.signClientAssertion({clientId:opened.profile.clientId,audience,issuedAt:Math.floor(this.now().getTime()/1000),jti:randomUUID()})
  const message={thid:operation,jti:operation,iss:opened.profile.actorDid,aud:audience,client_id:opened.profile.clientId,body:{client_id:opened.profile.clientId,sub:opened.profile.actorDid,id_token:text(input.idToken),...(memberVp?{vp_token:memberVp}:{}),client_assertion:assertion,client_assertion_type:'private_key_jwt',acr_values:'urn:antifraud:acr:openid4vp:individual',purpose:'TREAT',scope:requested.join(' ')}}
  const result=await(await this.transport(input,opened)).exchange(path,message,this.options.gateway.responseIssuer,this.options.pollOptions)
  const envelope=record(result.poll.body)
  if(envelope.jti!==operation)throw denied()
  const body=record(envelope.body),accessToken=text(body.access_token)
  const {scopes,claims}=await this.token(accessToken,opened,text(patient),requested,body,exactScope)
  return {accessToken,scopes,expiresAt:Number(claims.exp)}
 }
 private async readSelectedGrant(opened: Opened) {
  const { session, profile } = opened
  const { sessionId, subjectDid, selectedSubjectDid, sealedAccessToken, scopes } = session
  if (!subjectDid || !selectedSubjectDid || !sealedAccessToken || !scopes.length) throw denied()
  const assignment = session.authorizedSubjects?.find(subject =>
    subject.subjectDid === selectedSubjectDid && subject.transportSubjectDid === subjectDid)
  if (!assignment || session.actorMode !== assignment.actorMode || !equal(session.attester, assignment.attester)) throw denied()

  const accessToken = await this.options.sealer.unseal(sealedAccessToken, `${sessionId}:access-token`)
  // The signed response correlated the original HTTP operation before sealing.
  // The token has its own identifier; resolve re-verifies its current authority and time claims.
  const parts = accessToken.split('.')
  if (parts.length !== 3) throw denied()
  const { claims } = await this.token(accessToken, opened, subjectDid, scopes,
    { subject: subjectDid, scope: scopes.join(' '), token_type: 'Bearer' })
  return {
    subjectDid, selectedSubjectDid, accessToken, scopes: [...scopes],
    actorMode: session.actorMode ?? profile.actorMode, expiresAt: Number(claims.exp),
    ...(session.attester ? { attester: session.attester } : {}),
  }
 }

 async resolveSession(input: SessionInput): Promise<RegisteredProfileSelectedSession> {
  const opened = await this.opened(input)
  const { expiresAt, ...grant } = await this.readSelectedGrant(opened)
  await this.commit(opened)
  return {
    sessionId: input.sessionId,
    profile: this.profileView(opened.profile, opened.session),
    ...grant,
    ...await this.capabilities(input, opened, expiresAt),
  }
 }
}
