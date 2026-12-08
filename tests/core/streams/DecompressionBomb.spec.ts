import { deflateSync } from 'zlib';

import {
  decodePDFRawStream,
  PDFContext,
  PDFInvalidObject,
  PDFRawStream,
  PDFRef,
} from 'src/core';
import { PDFDocument } from 'src/index';

const MB = 1024 * 1024;

// Larger than the 100 MB decoded-size cap that the fix for CVE-2026-82864
// (GHSA-vrqm-gvq7-rrwh) adds to `DecodeStream.ensureBuffer()`.
const DECODED_SIZE = 150 * MB;

const BOMB_REF = PDFRef.of(3);

const deflateBomb = (decodedSize: number): Uint8Array =>
  deflateSync(Buffer.alloc(decodedSize), { level: 9 });

/**
 * Builds a minimal PDF whose only stream is a FlateDecode object stream that
 * inflates to `decodedSize` zero bytes. `PDFDocument.load()` eagerly decodes
 * object streams, so no further API calls are needed to trigger the decode.
 */
const buildObjectStreamBomb = (decodedSize: number): Uint8Array => {
  const compressed = deflateBomb(decodedSize);

  return Buffer.concat([
    Buffer.from(
      [
        '%PDF-1.5',
        '1 0 obj',
        '<< /Type /Catalog /Pages 2 0 R >>',
        'endobj',
        '2 0 obj',
        '<< /Type /Pages /Kids [] /Count 0 >>',
        'endobj',
        `${BOMB_REF.objectNumber} 0 obj`,
        `<< /Type /ObjStm /N 0 /First 0 /Filter /FlateDecode /Length ${compressed.length} >>`,
        'stream',
        '',
      ].join('\n'),
      'latin1',
    ),
    compressed,
    Buffer.from(
      [
        '',
        'endstream',
        'endobj',
        'trailer',
        '<< /Size 4 /Root 1 0 R >>',
        'startxref',
        '0',
        '%%EOF',
        '',
      ].join('\n'),
      'latin1',
    ),
  ]);
};

describe(`decompression bomb (CVE-2026-82864)`, () => {
  const origConsoleWarn = console.warn;

  beforeAll(() => {
    console.warn = jest.fn();
  });

  afterAll(() => {
    console.warn = origConsoleWarn;
  });

  it(`refuses to decode a stream that inflates past the decoded-size limit`, () => {
    const context = PDFContext.create();
    const compressed = deflateBomb(DECODED_SIZE);
    const dict = context.obj({ Filter: 'FlateDecode' });
    const stream = PDFRawStream.of(dict, compressed);

    expect(compressed.length).toBeLessThan(1 * MB);
    expect(() => decodePDFRawStream(stream).decode()).toThrow();
  }, 60_000);

  it(`rejects a PDF containing an object stream bomb when throwOnInvalidObject=true`, async () => {
    const bomb = buildObjectStreamBomb(DECODED_SIZE);

    // The whole file is a fraction of a megabyte, so upload size limits on the
    // caller's side do not protect against it.
    expect(bomb.length).toBeLessThan(1 * MB);

    await expect(
      PDFDocument.load(bomb, {
        updateMetadata: false,
        throwOnInvalidObject: true,
      }),
    ).rejects.toThrow();
  }, 60_000);

  it(`does not inflate an object stream bomb when loading with default options`, async () => {
    const bomb = buildObjectStreamBomb(DECODED_SIZE);

    // By default the parser recovers from objects it cannot parse by keeping
    // them as opaque `PDFInvalidObject`s, so the load itself still succeeds.
    const pdfDoc = await PDFDocument.load(bomb, { updateMetadata: false });

    expect(pdfDoc.context.lookup(BOMB_REF)).toBeInstanceOf(PDFInvalidObject);
  }, 60_000);
});
