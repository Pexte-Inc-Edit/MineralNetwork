package mineral

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxSafeInteger = 1<<53 - 1

func parseObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) || !validSurrogates(data) {
		return nil, errors.New("invalid Unicode in protocol JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("expected one JSON value")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	return object, nil
}

// encoding/json replaces lone surrogates. The signed JSON format rejects them.
func validSurrogates(data []byte) bool {
	inString := false
	for index := 0; index < len(data); index++ {
		switch data[index] {
		case '"':
			inString = !inString
		case '\\':
			if !inString || index+1 >= len(data) {
				return false
			}
			index++
			if data[index] != 'u' {
				continue
			}
			if index+4 >= len(data) {
				return false
			}
			unit, err := strconv.ParseUint(string(data[index+1:index+5]), 16, 16)
			if err != nil {
				return false
			}
			index += 4
			if unit >= 0xdc00 && unit <= 0xdfff {
				return false
			}
			if unit >= 0xd800 && unit <= 0xdbff {
				if index+6 >= len(data) || data[index+1] != '\\' || data[index+2] != 'u' {
					return false
				}
				low, err := strconv.ParseUint(string(data[index+3:index+7]), 16, 16)
				if err != nil || low < 0xdc00 || low > 0xdfff {
					return false
				}
				index += 6
			}
		}
	}
	return true
}

func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > 63 {
		return nil, errors.New("JSON nesting exceeds the protocol limit")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid JSON member name")
			}
			if _, duplicate := object[name]; duplicate {
				return nil, errors.New("duplicate JSON member name")
			}
			if object[name], err = decodeValue(decoder, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := decoder.Token()
		return object, err
	case json.Delim('['):
		data := make([]any, 0)
		for decoder.More() {
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			data = append(data, value)
		}
		_, err := decoder.Token()
		return data, err
	default:
		if _, unexpected := token.(json.Delim); unexpected {
			return nil, errors.New("unexpected JSON delimiter")
		}
		return token, nil
	}
}

// The v1 signed objects use safe integers exclusively. The canonical form
// follows RFC 8785 for the types admitted by those objects.
func canonicalizeV1(value any) ([]byte, error) {
	var result strings.Builder
	if err := writeCanonical(&result, value); err != nil {
		return nil, err
	}
	return []byte(result.String()), nil
}

func writeCanonical(result *strings.Builder, value any) error {
	switch value := value.(type) {
	case nil:
		result.WriteString("null")
	case bool:
		result.WriteString(strconv.FormatBool(value))
	case json.Number:
		number, err := value.Int64()
		if err != nil || number > maxSafeInteger || number < -maxSafeInteger {
			return errors.New("expected a safe protocol integer")
		}
		result.WriteString(strconv.FormatInt(number, 10))
	case string:
		writeJSONString(result, value)
	case []any:
		result.WriteByte('[')
		for index, item := range value {
			if index != 0 {
				result.WriteByte(',')
			}
			if err := writeCanonical(result, item); err != nil {
				return err
			}
		}
		result.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		result.WriteByte('{')
		for index, key := range keys {
			if index != 0 {
				result.WriteByte(',')
			}
			writeJSONString(result, key)
			result.WriteByte(':')
			if err := writeCanonical(result, value[key]); err != nil {
				return err
			}
		}
		result.WriteByte('}')
	default:
		return fmt.Errorf("unexpected protocol value %T", value)
	}
	return nil
}

func utf16Less(left, right string) bool {
	a, b := utf16.Encode([]rune(left)), utf16.Encode([]rune(right))
	for index, unit := range a {
		if index >= len(b) {
			return false
		}
		if unit != b[index] {
			return unit < b[index]
		}
	}
	return len(a) < len(b)
}

func writeJSONString(result *strings.Builder, value string) {
	const hex = "0123456789abcdef"
	result.WriteByte('"')
	for _, character := range value {
		switch character {
		case '"', '\\':
			result.WriteByte('\\')
			result.WriteRune(character)
		case '\b':
			result.WriteString(`\b`)
		case '\t':
			result.WriteString(`\t`)
		case '\n':
			result.WriteString(`\n`)
		case '\f':
			result.WriteString(`\f`)
		case '\r':
			result.WriteString(`\r`)
		default:
			if character < 0x20 {
				result.WriteString(`\u00`)
				result.WriteByte(hex[character>>4])
				result.WriteByte(hex[character&0xf])
			} else {
				result.WriteRune(character)
			}
		}
	}
	result.WriteByte('"')
}
