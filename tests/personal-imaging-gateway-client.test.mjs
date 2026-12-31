// Flow contract: personal imaging operations use the selected subject grant, preserve binary DICOM bytes, and treat any unsuccessful gateway response as terminal.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildPersonalImagingStudyScope,
  dicomMediaType,
  PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE,
} from 'sos-data-utils-ts/personal-imaging-study-contract';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { PersonalImagingGatewayClient } from '../dist/personal-imaging-gateway-client.js';

test('the client sends exact claims, instance bytes and an opaque study scope', async () => {
  const subjectDid = `${safe.didWeb}:subject`;
  const routes = [];
  const bytes = Uint8Array.of(0, 1, 255).buffer;
  const instance = PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE.manifest[0];
  const client = new PersonalImagingGatewayClient({
    baseUrl: safe.httpsBaseUrl, accessToken: 'test-imaging-bearer', subjectDid,
    scope: buildPersonalImagingStudyScope(subjectDid),
    routeContext: { tenantId: safe.tenantId, jurisdiction: safe.countryIso2, sector: 'health-care' },
    async fetchImpl(url, init) {
      routes.push([new URL(url), init]);
      if (init.method === 'PUT') return new Response(null, { status: 204 });
      if (init.headers.Accept === dicomMediaType) return new Response(bytes, { headers: { 'Content-Type': dicomMediaType } });
      return Response.json(PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE);
    },
  });
  const studyId = Buffer.alloc(32, 42).toString('base64url');
  await client.start(PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE);
  await client.store(studyId, instance.seriesUid, instance.instanceUid, bytes);
  assert.deepEqual(await (await client.readInstance(studyId, instance.instanceUid)).arrayBuffer(), bytes);
  assert.equal(routes.every(([url, init]) => url.origin === safe.httpsBaseUrl
    && url.searchParams.get('subject') === subjectDid && init.headers.Authorization === 'Bearer test-imaging-bearer'), true);
  assert.deepEqual(JSON.parse(routes[0][1].body), PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE);
  assert.equal(routes[1][1].body, bytes);
  await assert.rejects(client.readInstance('../arbitrary', instance.instanceUid));
  assert.equal(routes.length, 3);
});
