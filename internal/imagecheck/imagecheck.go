package imagecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/jpeg"
	"image/png"
)

const (
	TypeJPEG = "image/jpeg"
	TypePNG  = "image/png"

	ClassValidation = "validation"
	ClassSecurity   = "security"

	CodeFileTooLarge          = "FILE_TOO_LARGE"
	CodeFileEmpty             = "FILE_EMPTY"
	CodeFileNameInvalid       = "FILE_NAME_INVALID"
	CodeFileTypeNotAllowed    = "FILE_TYPE_NOT_ALLOWED"
	CodeFileTypeMismatch      = "FILE_TYPE_MISMATCH"
	CodeFileDisguised         = "FILE_CONTENT_DISGUISED"
	CodeFilePixelsExceeded    = "FILE_PIXELS_EXCEEDED"
	CodeFileDecodeFailed      = "FILE_DECODE_FAILED"
	CodeFileTrailingData      = "FILE_TRAILING_DATA"
	CodeFileFormatUnsupported = "FILE_FORMAT_UNSUPPORTED"
	CodeFileTimeout           = "FILE_TIMEOUT"
	CodeFileProcessingFailed  = "FILE_PROCESSING_FAILED"

	limitBytesCeiling  = 1 << 30
	limitPixelsCeiling = 1 << 28
	limitSideCeiling   = 65535
	jpegQuality        = 90
)

var catalogue = map[string]string{
	CodeFileTooLarge:          ClassValidation,
	CodeFileEmpty:             ClassValidation,
	CodeFileNameInvalid:       ClassValidation,
	CodeFileTypeNotAllowed:    ClassValidation,
	CodeFileTypeMismatch:      ClassValidation,
	CodeFileDisguised:         ClassSecurity,
	CodeFilePixelsExceeded:    ClassValidation,
	CodeFileDecodeFailed:      ClassValidation,
	CodeFileTrailingData:      ClassSecurity,
	CodeFileFormatUnsupported: ClassValidation,
	CodeFileTimeout:           ClassValidation,
	CodeFileProcessingFailed:  ClassValidation,
}

var (
	errNotImage     = errors.New("imagecheck: data is not a jpeg or png image")
	errNotCanonical = errors.New("imagecheck: image is not in the re-encoded form")
	errEmbedded     = errors.New("imagecheck: image carries an embedded file signature")
)

type Limits struct {
	MaxBytes  int64
	MaxPixels int64
	MaxWidth  int
	MaxHeight int
	Types     []string
}

type Result struct {
	Type   string
	Width  int
	Height int
	Data   []byte
	Digest string
}

type Header struct {
	Type   string
	Width  int
	Height int
}

type Problem struct {
	Code  string
	Class string
}

func (p *Problem) Error() string {
	return "image refused: " + p.Code
}

func Classify(code string) (string, bool) {
	class, ok := catalogue[code]
	return class, ok
}

func refuse(code string) (Result, error) {
	return Result{}, &Problem{Code: code, Class: catalogue[code]}
}

func (l Limits) Validate() error {
	if l.MaxBytes < 1 || l.MaxBytes > limitBytesCeiling {
		return errors.New("imagecheck: byte limit must be between 1 and 1073741824")
	}
	if l.MaxPixels < 1 || l.MaxPixels > limitPixelsCeiling {
		return errors.New("imagecheck: pixel limit must be between 1 and 268435456")
	}
	if l.MaxWidth < 1 || l.MaxWidth > limitSideCeiling || l.MaxHeight < 1 || l.MaxHeight > limitSideCeiling {
		return errors.New("imagecheck: width and height limits must be between 1 and 65535")
	}
	if len(l.Types) == 0 {
		return errors.New("imagecheck: at least one image type must be allowed")
	}
	for i, kind := range l.Types {
		if kind != TypeJPEG && kind != TypePNG {
			return errors.New("imagecheck: allowed types must be image/jpeg or image/png")
		}
		for _, earlier := range l.Types[:i] {
			if earlier == kind {
				return errors.New("imagecheck: allowed types must not repeat")
			}
		}
	}
	return nil
}

func (l Limits) allows(kind string) bool {
	for _, allowed := range l.Types {
		if allowed == kind {
			return true
		}
	}
	return false
}

func (l Limits) fits(width, height int) bool {
	if width < 1 || height < 1 || width > l.MaxWidth || height > l.MaxHeight {
		return false
	}
	return int64(width)*int64(height) <= l.MaxPixels
}

func Inspect(filename, declaredType string, data []byte, limits Limits) (Result, error) {
	if err := limits.Validate(); err != nil {
		return Result{}, err
	}
	if len(data) == 0 {
		return refuse(CodeFileEmpty)
	}
	if int64(len(data)) > limits.MaxBytes {
		return refuse(CodeFileTooLarge)
	}
	named, code := typeFromName(filename)
	if code != "" {
		return refuse(code)
	}
	if !limits.allows(named) || !limits.allows(mediaType(declaredType)) {
		return refuse(CodeFileTypeNotAllowed)
	}
	kind := sniff(data)
	if kind == "" && scan(data, activeLeads) {
		return refuse(CodeFileDisguised)
	}
	if kind == "" || kind != named || kind != mediaType(declaredType) {
		return refuse(CodeFileTypeMismatch)
	}
	lay := survey(kind, data)
	if lay.sized && !limits.fits(lay.width, lay.height) {
		return refuse(CodeFilePixelsExceeded)
	}
	config, err := decodeConfig(kind, data)
	if err != nil {
		if lay.unsupported || unsupported(err) {
			return refuse(CodeFileFormatUnsupported)
		}
		return refuse(CodeFileDecodeFailed)
	}
	if !limits.fits(config.Width, config.Height) {
		return refuse(CodeFilePixelsExceeded)
	}
	if lay.unsupported {
		return refuse(CodeFileFormatUnsupported)
	}
	if lay.broken || !lay.sized || lay.width != config.Width || lay.height != config.Height {
		return refuse(CodeFileDecodeFailed)
	}
	if lay.end < len(data) || lay.embedded {
		return refuse(CodeFileTrailingData)
	}
	if lay.orientation >= 5 && !limits.fits(config.Height, config.Width) {
		return refuse(CodeFilePixelsExceeded)
	}
	img, err := decode(kind, data[:lay.end])
	if err != nil {
		if unsupported(err) {
			return refuse(CodeFileFormatUnsupported)
		}
		return refuse(CodeFileDecodeFailed)
	}
	if img.Bounds().Dx() != config.Width || img.Bounds().Dy() != config.Height {
		return refuse(CodeFileDecodeFailed)
	}
	if _, fourChannel := img.(*image.CMYK); fourChannel {
		return refuse(CodeFileFormatUnsupported)
	}
	img = orient(img, lay.orientation)
	out, err := encode(kind, img, len(data))
	if err != nil {
		return Result{}, errors.New("imagecheck: encoding failed: " + err.Error())
	}
	header, err := Probe(out)
	if errors.Is(err, errEmbedded) {
		return refuse(CodeFileTrailingData)
	}
	if err != nil {
		return Result{}, err
	}
	if header.Type != kind || !limits.fits(header.Width, header.Height) {
		return Result{}, errNotCanonical
	}
	sum := sha256.Sum256(out)
	return Result{Type: kind, Width: header.Width, Height: header.Height, Data: out, Digest: hex.EncodeToString(sum[:])}, nil
}

func Probe(data []byte) (Header, error) {
	kind := sniff(data)
	if kind == "" {
		return Header{}, errNotImage
	}
	lay := survey(kind, data)
	if lay.broken || lay.unsupported || !lay.sized || !lay.canonical || lay.end != len(data) || lay.width < 1 || lay.height < 1 {
		return Header{}, errNotCanonical
	}
	body := data
	if kind == TypePNG {
		body = data[len(pngSignature):]
	}
	if lay.embedded || hasSignature(body) {
		return Header{}, errEmbedded
	}
	return Header{Type: kind, Width: lay.width, Height: lay.height}, nil
}

func sniff(data []byte) string {
	if bytes.HasPrefix(data, pngSignature) {
		return TypePNG
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return TypeJPEG
	}
	return ""
}

func survey(kind string, data []byte) layout {
	if kind == TypePNG {
		return surveyPNG(data)
	}
	return surveyJPEG(data)
}

func decodeConfig(kind string, data []byte) (image.Config, error) {
	if kind == TypePNG {
		return png.DecodeConfig(bytes.NewReader(data))
	}
	return jpeg.DecodeConfig(bytes.NewReader(data))
}

func decode(kind string, data []byte) (image.Image, error) {
	if kind == TypePNG {
		return png.Decode(bytes.NewReader(data))
	}
	return jpeg.Decode(bytes.NewReader(data))
}

func encode(kind string, img image.Image, hint int) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(hint)
	if kind == TypePNG {
		encoder := png.Encoder{CompressionLevel: png.DefaultCompression}
		if err := encoder.Encode(&buf, img); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: jpegQuality}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func unsupported(err error) bool {
	var lossy jpeg.UnsupportedError
	var lossless png.UnsupportedError
	return errors.As(err, &lossy) || errors.As(err, &lossless)
}
