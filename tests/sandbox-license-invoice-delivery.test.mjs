// Flow contract: the registered checkout supplies one exact signed-transport invoice collection. Read its PDF, UBL and separately appended checkout receipt, then send the exact bytes only to the enrolled buyer. Retries use the same offer, buyer and content identifiers. Missing evidence or a different destination prevents delivery.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import * as sdk from '../dist/index.js'

const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const request = {offerId:'offer-fixture',checkoutSessionId:'cs_test_fixture'}
const invoiceIdentifier = 'licensed-invoice'
const issuerReference = 'did:web:seller.example'
const recipientReference = 'urn:tenant:buyer'
const collection = {resourceType:'Bundle',type:'collection',entry:[]}
const originals = {pdf:Buffer.from('%PDF-1.4\nfixture'),ubl:Buffer.from('<Invoice/>'),appendedDocument:Buffer.from('{"paymentStatus":"paid"}')}
const expectedBinding = {invoiceReference:invoiceIdentifier,pdfContentId:hash(originals.pdf),ublContentId:hash(originals.ubl),
 checkoutReceiptContentId:hash(originals.appendedDocument)}

function fixture() {
 const observed=[]
 let state='available'
 const options={
  client:{async confirmSandboxLicenseOrder(input){
   assert.deepEqual(input,request)
   observed.push('checkout')
   return {offerId:request.offerId,receipt:{claims:{}},issuedInvoice:{invoiceIdentifier,issuerReference,recipientReference,collection}}
  }},
  readIssuedInvoiceCollection(binding,value){
   assert.deepEqual(value,collection)
   assert.deepEqual(binding,{invoiceIdentifier,issuerReference,recipientReference,pdfIdentifier:invoiceIdentifier+'-pdf',
    ublIdentifier:invoiceIdentifier+'-json',appendedDocument:{identifier:invoiceIdentifier+'-payment-receipt',mediaType:'application/json'}})
   observed.push('read')
   if(state==='missing-receipt')return {pdf:originals.pdf,ubl:originals.ubl}
   return originals
  },
  async resolveDelivery(selection){
   observed.push('resolve')
   assert.deepEqual(selection,{issuerReference,recipientReference,invoiceIdentifier})
   if(state==='unavailable')return
   return {issuerReference,recipientReference:state==='foreign'?'urn:tenant:foreign':recipientReference,async send(input){
    observed.push('send')
    assert.deepEqual(input.binding,expectedBinding)
    const files=await input.readOriginals()
    assert.deepEqual(Buffer.from(files.pdf),originals.pdf)
    assert.deepEqual(Buffer.from(files.ubl),originals.ubl)
    assert.deepEqual(Buffer.from(files.checkoutReceipt),originals.appendedDocument)
    if(state==='transport-failed')throw new Error('fixture transport failed')
    if(state==='awaiting-proof')return {proof:{status:'pending'}}
    return {proof:{status:'registered'}}
   }}
  },
 }
 return {options,observed,setState:value=>{state=value}}
}

test('retries an interrupted delivery from the same confirmed checkout and hashes all three originals',async()=>{
 const f=fixture()
 f.setState('transport-failed')
 await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/fixture transport failed/)
 f.setState('available')
 const delivered=await sdk.dispatchSandboxLicenseInvoice(request,f.options)
 assert.deepEqual(delivered,{offerId:request.offerId,receipt:{claims:{}},delivery:{proof:{status:'registered'}}})
 assert.deepEqual(f.observed,['checkout','read','resolve','send','checkout','read','resolve','send'])
})

test('requires the exact checkout receipt and enrolment for the named buyer before delivery',async()=>{
 for(const state of ['missing-receipt','foreign','unavailable']){
  const f=fixture()
  f.setState(state)
  await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/sandbox_license_invoice_/)
  assert.ok(!f.observed.includes('send'))
 }
})

test('does not acknowledge delivery while the organization proof is pending',async()=>{
 const f=fixture()
 f.setState('awaiting-proof')
 await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/sandbox_license_invoice_proof_unavailable/)
 assert.equal(f.observed.at(-1),'send')
})
