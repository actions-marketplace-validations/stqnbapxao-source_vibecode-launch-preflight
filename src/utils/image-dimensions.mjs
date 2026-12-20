import fs from "node:fs";

/**
 * @typedef {Object} ImageDimensionsResult
 * @property {boolean} valid Whether the file is a well-formed PNG, JPEG, or WebP image.
 * @property {"png"|"jpeg"|"webp"|"unknown"} format Detected image container format.
 * @property {number|null} width Image width in pixels.
 * @property {number|null} height Image height in pixels.
 * @property {string|null} error Reason if invalid.
 */

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/**
 * Parse PNG IHDR width and height from raw bytes.
 * @param {Buffer} buf Binary image buffer.
 * @returns {ImageDimensionsResult}
 */
function parsePng(buf) {
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_MAGIC)) {
    return { valid: false, format: "unknown", width: null, height: null, error: "Invalid PNG signature or truncated header." };
  }
  const chunkType = buf.toString("ascii", 12, 16);
  if (chunkType !== "IHDR") {
    return { valid: false, format: "png", width: null, height: null, error: "Missing PNG IHDR chunk." };
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width === 0 || height === 0) {
    return { valid: false, format: "png", width, height, error: "PNG image has zero width or height." };
  }
  return { valid: true, format: "png", width, height, error: null };
}

/**
 * Parse JPEG SOF marker width and height from raw bytes.
 * @param {Buffer} buf Binary image buffer.
 * @returns {ImageDimensionsResult}
 */
function parseJpeg(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return { valid: false, format: "unknown", width: null, height: null, error: "Invalid JPEG SOI marker." };
  }
  let offset = 2;
  while (offset + 3 < buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    while (offset < buf.length && buf[offset] === 0xff) {
      offset += 1;
    }
    if (offset >= buf.length) {
      break;
    }
    const marker = buf[offset];
    offset += 1;

    // Standalone markers without length field (TEM, RST0..7, SOI, EOI)
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9)) {
      if (marker === 0xd9) break;
      continue;
    }

    if (offset + 1 >= buf.length) break;
    const segmentLength = buf.readUInt16BE(offset);
    if (segmentLength < 2 || offset + segmentLength > buf.length) {
      break;
    }

    const isSof =
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf);

    if (isSof) {
      if (segmentLength < 7 || offset + 6 >= buf.length) {
        return { valid: false, format: "jpeg", width: null, height: null, error: "Truncated JPEG SOF frame header." };
      }
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      if (width === 0 || height === 0) {
        return { valid: false, format: "jpeg", width, height, error: "JPEG image has zero width or height." };
      }
      return { valid: true, format: "jpeg", width, height, error: null };
    }

    offset += segmentLength;
  }
  return { valid: false, format: "jpeg", width: null, height: null, error: "No JPEG SOF dimension frame found." };
}

/**
 * Parse WebP VP8, VP8L, or VP8X dimensions from raw bytes.
 * @param {Buffer} buf Binary image buffer.
 * @returns {ImageDimensionsResult}
 */
function parseWebp(buf) {
  if (
    buf.length < 30 ||
    buf.toString("ascii", 0, 4) !== "RIFF" ||
    buf.toString("ascii", 8, 12) !== "WEBP"
  ) {
    return { valid: false, format: "unknown", width: null, height: null, error: "Invalid RIFF/WEBP header." };
  }
  const chunk = buf.toString("ascii", 12, 16);
  if (chunk === "VP8 " && buf.length >= 30) {
    // Keyframe start code 0x9d 0x01 0x2a at byte 23..25
    if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) {
      return { valid: false, format: "webp", width: null, height: null, error: "Invalid WebP VP8 frame header." };
    }
    const width = buf.readUInt16LE(26) & 0x3fff;
    const height = buf.readUInt16LE(28) & 0x3fff;
    return width > 0 && height > 0
      ? { valid: true, format: "webp", width, height, error: null }
      : { valid: false, format: "webp", width, height, error: "WebP image has zero width or height." };
  }
  if (chunk === "VP8L" && buf.length >= 25) {
    if (buf[20] !== 0x2f) {
      return { valid: false, format: "webp", width: null, height: null, error: "Invalid WebP VP8L signature byte." };
    }
    const bits = buf.readUInt32LE(21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >> 14) & 0x3fff) + 1;
    return { valid: true, format: "webp", width, height, error: null };
  }
  if (chunk === "VP8X" && buf.length >= 30) {
    const width = 1 + buf.readUIntLE(24, 3);
    const height = 1 + buf.readUIntLE(27, 3);
    return { valid: true, format: "webp", width, height, error: null };
  }
  return { valid: false, format: "webp", width: null, height: null, error: "Unsupported or truncated WebP chunk." };
}

/**
 * Inspect PNG, JPEG, or WebP dimensions directly from a buffer without external libraries.
 * @param {Buffer} buf Raw file bytes.
 * @returns {ImageDimensionsResult}
 */
export function inspectImageDimensionsFromBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length === 0) {
    return { valid: false, format: "unknown", width: null, height: null, error: "Image file is empty." };
  }
  if (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_MAGIC)) {
    return parsePng(buf);
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8) {
    return parseJpeg(buf);
  }
  if (buf.length >= 12 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP") {
    return parseWebp(buf);
  }
  return {
    valid: false,
    format: "unknown",
    width: null,
    height: null,
    error: "File is not a recognized PNG, JPEG, or WebP binary."
  };
}

/**
 * Read an image file from disk and inspect its PNG/JPEG/WebP dimensions.
 * @param {string} filePath Absolute path to the local image file.
 * @returns {ImageDimensionsResult}
 */
export function inspectImageDimensions(filePath) {
  const fd = fs.openSync(filePath, "r");
  try {
    const stats = fs.fstatSync(fd);
    if (!stats.isFile() || stats.size === 0) {
      return { valid: false, format: "unknown", width: null, height: null, error: "Image file is empty or not a regular file." };
    }
    // Read up to 256 KB to locate JPEG SOF markers past large EXIF/XMP APP segments
    const bytesToRead = Math.min(stats.size, 262144);
    const buf = Buffer.allocUnsafe(bytesToRead);
    const bytesRead = fs.readSync(fd, buf, 0, bytesToRead, 0);
    return inspectImageDimensionsFromBuffer(buf.subarray(0, bytesRead));
  } finally {
    fs.closeSync(fd);
  }
}
