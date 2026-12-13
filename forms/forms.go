package forms

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	collections "github.com/antonybholmes/go-sys/collections"
	"github.com/gabriel-vasile/mimetype"
	"github.com/gin-gonic/gin"
)

type (
	ContentType string

	FormParser struct {
		parseErr            error
		maxBytes            int64
		allowedContentTypes collections.Set[string]
		once                sync.Once
	}

	FormFile struct {
		Content     multipart.File
		Close       func() error
		Filename    string
		ContentType string
		Size        int64
	}
)

const (
	MaxBytes       = 10 << 20 // 10 MB
	bodyLimitedKey = "formparser.bodyLimited"

	ContentTypeText  = "text/plain"
	ContentTypeCSV   = "text/csv"
	ContentTypeJSON  = "application/json"
	ContentTypeExcel = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
)

var (
	// unsafeChars is a regular expression that matches any character
	// not allowed in filenames or content types. Everything that is
	// not matched by this regex will be replaced
	unsafeChars         = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
	underscoreRuns      = regexp.MustCompile(`_+`)
	allowedContentTypes = collections.NewSet(
		"image/jpeg",
		"image/png",
		"application/pdf",

		// excel
		ContentTypeExcel,
		// text
		ContentTypeText,
		ContentTypeCSV,

		ContentTypeJSON,
	)
)

func NewFormParser() *FormParser {
	return &FormParser{maxBytes: MaxBytes,
		//set some reasonable defaults
		allowedContentTypes: allowedContentTypes,
	}
}

func (p *FormParser) MaxBytes() int64 {
	return p.maxBytes
}

func (p *FormParser) SetMaxBody(maxBytes int64) *FormParser {
	p.maxBytes = maxBytes
	return p
}

func (p *FormParser) AllowedContentTypes() collections.Set[string] {
	return p.allowedContentTypes
}

func (p *FormParser) SetDefaultAllowedContentTypes() *FormParser {
	p.allowedContentTypes = allowedContentTypes
	return p
}

func (p *FormParser) SetAllowedContentTypes(contentTypes ...string) *FormParser {
	p.allowedContentTypes = collections.NewSet(contentTypes...)
	return p
}

func (p *FormParser) SetAllowedContentType(contentType string) *FormParser {
	p.allowedContentTypes = collections.NewSet(contentType)
	return p
}

func (p *FormParser) SetAllowedContentTypeJSON() *FormParser {
	return p.SetAllowedContentType(ContentTypeJSON)
}

func (p *FormParser) SetAllowedContentTypeExcel() *FormParser {
	return p.SetAllowedContentType(ContentTypeExcel)
}

func (p *FormParser) ensureParsed(c *gin.Context) (*multipart.Form, error) {
	if _, exists := c.Get(bodyLimitedKey); !exists {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, p.maxBytes)
		c.Set(bodyLimitedKey, true)
	}
	return c.MultipartForm() // Go caches the result on c.Request.MultipartForm after the 1st call
}

func (p *FormParser) Field(c *gin.Context, field string) (string, error) {
	if _, err := p.ensureParsed(c); err != nil {
		return "", err // Surfaces *http.MaxBytesError immediately
	}

	return c.PostForm(field), nil
}

// Get all files with same name, e.g. images
func (p *FormParser) GetFormFileGroup(c *gin.Context, field string) ([]*FormFile, func(), error) {
	form, err := p.ensureParsed(c)

	if err != nil {
		return nil, nil, err // Surfaces *http.MaxBytesError immediately instead of hiding it!
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, p.maxBytes)

	files := form.File[field]

	if len(files) == 0 {
		_ = form.RemoveAll()
		return nil, nil, errors.New("a multipart file field named " + field + " is required")
	}

	formFiles := make([]*FormFile, 0, len(files))

	for _, file := range files {

		if !ValidMetadata(file.Filename, 1024) {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, errors.New("invalid file metadata")
		}

		openedFile, err := file.Open()

		if err != nil {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, err
		}

		mime, err := DetectMIME(openedFile)

		if err != nil {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, err
		}

		contentType := mime.String()

		if !p.allowedContentTypes.Has(contentType) {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, errors.New("file type not allowed: " + contentType)
		}

		filename, err := SanitizeFilename(file.Filename)
		if err != nil {
			c.Request.MultipartForm.RemoveAll()
			return nil, nil, err
		}

		// Replace the file extension with the detected one
		filename = strings.TrimSuffix(filename, filepath.Ext(filename)) + mime.Extension()

		formFiles = append(formFiles, &FormFile{
			Content:     openedFile,
			Filename:    filename,
			ContentType: contentType,
			Size:        file.Size,
		})
	}

	// Helper to close any opened files and remove temp disk files
	cleanup := func() {
		for _, ff := range formFiles {
			if ff.Content != nil {
				_ = ff.Content.Close()
			}
		}
		_ = c.Request.MultipartForm.RemoveAll()
	}

	return formFiles, cleanup, nil
}

func (p *FormParser) GetFormFile(c *gin.Context, field string) (*FormFile, error) {
	if _, err := p.ensureParsed(c); err != nil {
		return nil, err // Surfaces *http.MaxBytesError immediately
	}

	file, err := c.FormFile(field)

	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return nil, errors.New("request body too large")
		} else {
			return nil, errors.New("a multipart file field named " + field + " is required")
		}
	}

	// // clean up but seems unnecessary if no multipart form was created
	// if p.c.Request.MultipartForm != nil {
	// 	defer func() {
	// 		if err := p.c.Request.MultipartForm.RemoveAll(); err != nil {
	// 			log.Error().Msgf("remove multipart temporary files: %v", err)
	// 		}
	// 	}()
	// }

	if !ValidMetadata(file.Filename, 1024) {
		return nil, errors.New("invalid file metadata")
	}

	cleanup := func() error {
		if c.Request.MultipartForm != nil {
			return c.Request.MultipartForm.RemoveAll()
		}
		return nil
	}

	content, err := file.Open()

	if err != nil {
		_ = cleanup()
		return nil, err
	}

	// detect MIME type for the opened file
	mime, err := DetectMIME(content)

	if err != nil {
		_ = cleanup()
		return nil, err
	}

	contentType := mime.String()

	if !p.allowedContentTypes.Has(contentType) {
		c.Request.MultipartForm.RemoveAll()
		return nil, errors.New("file type not allowed: " + contentType)
	}

	// Sanitize the original filename to prevent directory traversal and unsafe characters
	filename, err := SanitizeFilename(file.Filename)
	if err != nil {
		return nil, err
	}

	// to ignore what users send, replace extension with the detected one
	filename = strings.TrimSuffix(filename, filepath.Ext(filename)) + mime.Extension()

	return &FormFile{
		Content:     content,
		Filename:    filename,
		ContentType: contentType,
		Size:        file.Size,
		Close:       cleanup,
	}, nil
}

// GetFormFiles returns the requested multipart files in the order of the field names.
func (p *FormParser) GetFormFiles(c *gin.Context, fields ...string) ([]*FormFile, error) {
	formFiles := make([]*FormFile, 0, len(fields))

	for _, field := range fields {
		formFile, err := p.GetFormFile(c, field)
		if err != nil {
			return nil, err
		}

		formFiles = append(formFiles, formFile)
	}

	return formFiles, nil
}

// GetFormFileMap returns the requested multipart files keyed by field name.
func (p *FormParser) GetFormFileMap(c *gin.Context, fields ...string) (map[string]*FormFile, error) {
	fileMap := make(map[string]*FormFile, len(fields))

	for _, field := range fields {
		formFile, err := p.GetFormFile(c, field)
		if err != nil {
			return nil, err
		}

		fileMap[field] = formFile
	}

	return fileMap, nil
}

// ValidMetadata checks if a metadata value is valid based on UTF-8 encoding, absence of null bytes, and size limit.
func ValidMetadata(value string, maxBytes int) bool {
	// Check if the metadata value is valid UTF-8, does not contain null bytes, and is within the allowed size limit
	return len(value) <= maxBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func DetectMIME(file io.ReadSeeker) (*mimetype.MIME, error) {
	mtype, err := mimetype.DetectReader(file)
	if err != nil {
		return nil, err
	}

	// Reset stream back to the beginning for downstream consumers
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	return mtype, nil

	// buffer := make([]byte, 512)
	// n, err := io.ReadFull(file, buffer)
	// // io.EOF (empty file) and io.ErrUnexpectedEOF (< 512 bytes) are valid here
	// if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
	// 	return "", err
	// }

	// // Reset the file position back to byte 0
	// if _, err := file.Seek(0, io.SeekStart); err != nil {
	// 	return "", err
	// }

	// // Slice buffer[:n] so trailing zero-bytes don't skew detection on small files
	// return http.DetectContentType(buffer[:n]), nil
}

// Cleans up a filename by removing unsafe characters,
// collapsing underscores, and ensuring it is not empty or hidden.
func SanitizeFilename(name string) (string, error) {
	// 1. Strip any directory path (prevents "../" traversal)
	base := filepath.Base(name)

	// 2. Convert to lowercase and trim surrounding whitespace
	base = strings.ToLower(strings.TrimSpace(base))

	// 3. Avoid hidden files or empty names
	base = strings.TrimLeft(base, ".")

	// 4. Replace unsafe characters with underscores
	base = unsafeChars.ReplaceAllString(base, "_")

	// 5. Collapse consecutive underscores into a single underscore
	base = underscoreRuns.ReplaceAllString(base, "_")

	if base == "" {
		return "", errors.New("invalid filename")
	}

	return base, nil
}

func ContentTypeFromFilename(filename string) string {

	// 1. Extract the extension (must include the leading dot)
	ext := filepath.Ext(filename) // returns ".pdf"

	// 2. Look up the MIME type
	mimeType := mime.TypeByExtension(ext)

	// Handle unknown extensions
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	return mimeType
}
