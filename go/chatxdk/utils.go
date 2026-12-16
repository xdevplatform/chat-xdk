package chatxdk

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"unicode/utf8"
)

// ImageDimensions is returned by [DetectImageDimensions] when a supported image header is recognized.
type ImageDimensions struct {
	Width  uint32 `json:"width"`
	Height uint32 `json:"height"`
}

// EncryptedFileSize returns the exact size of a file once encrypted: the
// size its upload declares before the file is encrypted.
func EncryptedFileSize(plaintextSize uint64) (uint64, error) {
	value, err := ffiEncryptedFileSize(plaintextSize)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(value, 10, 64)
}

// UTF8ByteOffsetToUTF16 converts a UTF-8 byte offset into text (such as a Go
// string index from strings.Index) to a UTF-16 code-unit offset for
// [EntityTuple]. Returns an *Error of kind ErrorKindInvalidInput when
// byteOffset is out of range, does not lie on a UTF-8 character boundary, or
// the prefix contains invalid UTF-8.
func UTF8ByteOffsetToUTF16(text string, byteOffset int) (int, error) {
	if byteOffset < 0 || byteOffset > len(text) {
		return 0, &Error{
			Kind:    ErrorKindInvalidInput,
			Message: fmt.Sprintf("byteOffset %d is out of range for text of %d bytes", byteOffset, len(text)),
		}
	}
	if byteOffset < len(text) && !utf8.RuneStart(text[byteOffset]) {
		return 0, &Error{
			Kind:    ErrorKindInvalidInput,
			Message: fmt.Sprintf("byteOffset %d does not lie on a UTF-8 character boundary", byteOffset),
		}
	}
	prefix := text[:byteOffset]
	if !utf8.ValidString(prefix) {
		return 0, &Error{
			Kind:    ErrorKindInvalidInput,
			Message: "text prefix is not valid UTF-8",
		}
	}
	utf16Len := 0
	for _, r := range prefix {
		if r > 0xFFFF {
			utf16Len += 2
		} else {
			utf16Len++
		}
	}
	return utf16Len, nil
}

// CodePointOffsetToUTF16 converts a Unicode code-point (rune) offset into text
// to a UTF-16 code-unit offset for [EntityTuple]. Returns an *Error of kind
// ErrorKindInvalidInput when codePointOffset is negative, past the end of
// text, or text contains invalid UTF-8 before codePointOffset.
func CodePointOffsetToUTF16(text string, codePointOffset int) (int, error) {
	if codePointOffset < 0 {
		return 0, &Error{
			Kind:    ErrorKindInvalidInput,
			Message: fmt.Sprintf("codePointOffset %d must be non-negative", codePointOffset),
		}
	}
	utf16Len := 0
	count := 0
	i := 0
	for count < codePointOffset {
		if i >= len(text) {
			return 0, &Error{
				Kind:    ErrorKindInvalidInput,
				Message: fmt.Sprintf("codePointOffset %d is past the end of text (%d code points)", codePointOffset, count),
			}
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			return 0, &Error{
				Kind:    ErrorKindInvalidInput,
				Message: "text prefix is not valid UTF-8",
			}
		}
		if r > 0xFFFF {
			utf16Len += 2
		} else {
			utf16Len++
		}
		i += size
		count++
	}
	return utf16Len, nil
}

// BytesToBase64 encodes bytes to standard base64.
func BytesToBase64(data []byte) (string, error) {
	return ffiBytesToBase64(data)
}

// Base64ToBytes decodes a standard base64 string to bytes.
func Base64ToBytes(b64 string) ([]byte, error) {
	inner, err := ffiBase64ToBytes(b64)
	if err != nil {
		return nil, err
	}
	out, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// BytesToHex encodes bytes to a lowercase hex string.
func BytesToHex(data []byte) (string, error) {
	return ffiBytesToHex(data)
}

// HexToBytes decodes a hex string (even length, lowercase or uppercase digits) to bytes.
func HexToBytes(hex string) ([]byte, error) {
	inner, err := ffiHexToBytes(hex)
	if err != nil {
		return nil, err
	}
	out, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DetectMimeType returns a MIME type guessed from magic bytes (e.g. "image/png"), or ("", nil) if unknown.
func DetectMimeType(data []byte) (string, error) {
	mime, err := ffiDetectMimeType(data)
	if err != nil {
		return "", err
	}
	if mime == "" {
		return "", nil
	}
	return mime, nil
}

// DetectImageDimensions returns width and height when the format is supported, or (nil, nil) if unknown.
func DetectImageDimensions(data []byte) (*ImageDimensions, error) {
	s, err := ffiDetectImageDimensions(data)
	if err != nil {
		return nil, err
	}
	if s == "null" {
		return nil, nil
	}
	var d ImageDimensions
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// ExtractEntities extracts rich-text entities (emails, URLs, hashtags,
// mentions, cashtags) from text. Returned EntityTuples are sorted by start,
// non-overlapping, and carry half-open UTF-16 code-unit offsets.
func ExtractEntities(text string) ([]EntityTuple, error) {
	s, err := ffiExtractEntities(text)
	if err != nil {
		return nil, err
	}
	var raw [][3]json.RawMessage
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, err
	}
	out := make([]EntityTuple, 0, len(raw))
	for _, tuple := range raw {
		var start, end int
		var entityType string
		if err := json.Unmarshal(tuple[0], &start); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(tuple[1], &end); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(tuple[2], &entityType); err != nil {
			return nil, err
		}
		out = append(out, NewEntity(start, end, entityType))
	}
	return out, nil
}
