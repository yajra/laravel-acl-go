package acl

import (
	"context"
	"strings"
	"unicode"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/str"
)

// The first successful insert refreshes the entire resource after commit.
// Only skip the redundant ACL refresh for each subsequent permission. Host
// listeners still receive every Created event.
type batchedSlug struct{}

// CreateResource inserts the five standard permissions in PHP action order.
// Existing slugs are skipped, and only newly inserted models are returned.
// By default the permissions are not marked as system permissions.
func CreateResource(ctx context.Context, resource string, system ...bool) ([]Permission, error) {
	group, slug := resourceNames(resource)
	actions := [...]struct{ prefix, title string }{
		{"viewAny", "View Any"}, {"view", "View"}, {"create", "Create"}, {"update", "Update"}, {"delete", "Delete"},
	}
	return db.TransactionValue(ctx, func(ctx context.Context) ([]Permission, error) {
		created := make([]Permission, 0, len(actions))
		for _, a := range actions {
			p := Permission{Name: a.title + " " + group, Slug: a.prefix + "-" + slug, Resource: group, System: len(system) > 0 && system[0]}
			// A savepoint lets PostgreSQL continue after a duplicate slug.
			err := db.Transaction(ctx, func(ctx context.Context) error {
				if len(created) > 0 {
					ctx = context.WithValue(ctx, batchedSlug{}, p.Slug)
				}
				return model.Create(ctx, &p)
			})
			if db.IsUniqueViolation(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			created = append(created, p)
		}
		return created, nil
	})
}

// PHP title case lowers the rest of a word. Apostrophes and mid-letter
// punctuation preserve the word. Slug generation removes punctuation before
// collapsing separators and treats @ as the separate word "at".
func resourceNames(resource string) (string, string) {
	initial := true
	group := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsLetter(r):
			if initial {
				initial = false
				return unicode.ToTitle(r)
			}
			return unicode.ToLower(r)
		case r != '\'' && r != '’' && r != '.' && r != ':' && !unicode.IsMark(r):
			initial = true
		}
		return r
	}, resource)
	ascii := strings.ReplaceAll(str.ASCII(group), "@", "-at-")
	slug := str.Slug(strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || r == '-' || r == '_' {
			return r
		}
		return -1
	}, ascii))
	return group, slug
}
