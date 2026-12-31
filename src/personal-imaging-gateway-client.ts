import {
  buildPersonalImagingStudyPath,
  dicomMediaType,
  isDicomUid,
  maxDicomInstanceBytes,
  parsePersonalImagingStudyScope,
  personalImagingStudyCompleteAction,
  personalImagingStudyImportAction,
} from 'sos-data-utils-ts/personal-imaging-study-contract';

type Options = Readonly<{
  baseUrl: string;
  accessToken: string;
  subjectDid: string;
  scope: string;
  routeContext: Parameters<typeof buildPersonalImagingStudyPath>[0];
  fetchImpl?: typeof fetch;
}>;

function studyId(value: string) {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(value)) throw new TypeError('Invalid ImagingStudy reference.');
  return value;
}

export class PersonalImagingGatewayError extends Error {
  constructor(readonly status: number) { super('The Gateway declined the personal ImagingStudy request.'); }
}

/** Server-side transport for one registered profile grant pinned to one subject. */
export class PersonalImagingGatewayClient {
  private readonly root: URL;

  constructor(private readonly options: Options) {
    const gateway = new URL(options.baseUrl);
    if ((gateway.protocol !== 'https:' && (gateway.protocol !== 'http:' || !['localhost', '127.0.0.1', '[::1]'].includes(gateway.hostname)))
      || gateway.username || gateway.password || gateway.search || gateway.hash
      || !/^\S+$/u.test(options.accessToken) || parsePersonalImagingStudyScope(options.scope) !== options.subjectDid) {
      throw new TypeError('Invalid personal imaging gateway binding.');
    }
    this.root = new URL(buildPersonalImagingStudyPath(options.routeContext), gateway);
  }

  private async send(path: string, method: 'GET' | 'POST' | 'PUT', accept: string, body?: ArrayBuffer | string, contentType?: string, after?: string) {
    const url = new URL(this.root);
    url.pathname += path;
    url.searchParams.set('subject', this.options.subjectDid);
    if (after !== undefined) url.searchParams.set('after', studyId(after));
    const response = await (this.options.fetchImpl ?? fetch)(url, {
      method, cache: 'no-store', redirect: 'error', body,
      headers: { Authorization: `Bearer ${this.options.accessToken}`, Accept: accept, ...(contentType && { 'Content-Type': contentType }) },
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new PersonalImagingGatewayError(response.status);
    }
    return response;
  }

  async start(input: unknown) {
    return this.send(`/${personalImagingStudyImportAction}`, 'POST', 'application/json', JSON.stringify(input), 'application/json');
  }

  async status(id: string) {
    return this.send(`/${personalImagingStudyImportAction}/${studyId(id)}`, 'GET', 'application/json');
  }

  async store(id: string, series: string, instance: string, bytes: ArrayBuffer) {
    if (!isDicomUid(series) || !isDicomUid(instance) || bytes.byteLength === 0 || bytes.byteLength > maxDicomInstanceBytes) {
      throw new TypeError('Invalid DICOM instance upload.');
    }
    return this.send(`/${personalImagingStudyImportAction}/${studyId(id)}/series/${series}/instances/${instance}`,
      'PUT', 'application/json', bytes, dicomMediaType);
  }

  async complete(id: string) {
    return this.send(`/${personalImagingStudyImportAction}/${studyId(id)}/${personalImagingStudyCompleteAction}`, 'POST', 'application/json');
  }

  async list(after?: string) {
    return this.send('', 'GET', 'application/json', undefined, undefined, after);
  }

  async readStudy(id: string) {
    return this.send(`/${studyId(id)}`, 'GET', 'application/json');
  }

  async readInstance(id: string, instance: string) {
    if (!isDicomUid(instance)) throw new TypeError('Invalid DICOM instance UID.');
    const response = await this.send(`/${studyId(id)}/instances/${instance}`, 'GET', dicomMediaType);
    if (response.headers.get('Content-Type')?.split(';', 1)[0]?.trim().toLowerCase() !== dicomMediaType) {
      await response.body?.cancel();
      throw new PersonalImagingGatewayError(502);
    }
    return response;
  }
}
