<?php

namespace Yajra\Acl\Tests;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Yajra\Acl\Middleware\CanAtLeastMiddleware;
use Yajra\Acl\Middleware\PermissionMiddleware;
use Yajra\Acl\Middleware\RoleMiddleware;
use Yajra\Acl\Models\Permission;
use Yajra\Acl\Tests\Models\User;

// Run using the upstream package's Testbench configuration and autoloader.
final class ParityTest extends TestCase
{
    protected function seedDatabase(): void
    {
        $this->travelTo('2026-12-16 00:00:00');
        parent::seedDatabase();
    }

    public function test_capture_acl_contract(): void
    {
        $posts = Permission::createResource('Posts');
        $data['resource'] = $posts->map(fn ($p) => $p->only('name', 'slug', 'resource', 'system'))->all();
        $data['repeat'] = Permission::createResource('Posts')->count();
        $data['cache_count'] = count(cache('permissions.policies'));
        foreach (['blog ARTICLES', 'Résumé Forms', 'Café / users', 'Sales@HQ', 'user_reports', 'PDF.v2', 'Foo&Bar', "DON'T stop", 'myNewProducts', 'Über-accounts'] as $label) {
            $title = Str::title($label);
            $data['labels'][] = [$label, $title, Str::slug($title)];
        }

        $p = 'create-posts';
        $role = app('laravel-acl.directives.role');
        $any = app('laravel-acl.directives.canAtLeast');
        $data['guest'] = [$role->handle('guest'), $role->handle(['guest']), $any->handle($p)];
        $this->createRole('guest')->grantPermission($p);
        $data['guest'][] = $any->handle($p);
        $request = Request::create('/');
        $request->headers->set('X-Requested-With', 'XMLHttpRequest');
        $next = fn () => $this->fail('Unexpected guest access');
        foreach (['role' => new RoleMiddleware, 'permission' => new PermissionMiddleware] as $name => $guard) {
            $response = $guard->handle($request, $next, $p);
            $data[$name] = [
                'status' => $response->getStatusCode(),
                'type' => $response->headers->get('Content-Type'),
                'body' => $response->getData(true),
            ];
        }
        try {
            (new CanAtLeastMiddleware)->handle($request, $next, $p);
        } catch (HttpException $error) {
            $data['any'] = ['status' => $error->getStatusCode(), 'message' => $error->getMessage()];
        }

        $user = $this->createUser('editor');
        $editor = $this->createRole('editor');
        $user->attachRole($editor);
        Auth::login($user);
        $observe = function () use (&$data, $user, $editor, $p) {
            $u = $user->fresh();
            $data['states'][] = [
                'roles' => $u->getRoleSlugs(),
                'direct' => $u->permissions->pluck('slug')->all(),
                'inherited' => $u->getRolePermissions(),
                'combined' => array_values($u->getPermissions()),
                'can' => $u->can($p),
                'any' => $u->canAtLeast(['missing', $p]),
                'access' => $u->canAccess($p),
                'has_role' => $u->hasRole(['missing', 'editor']),
                'user_rows' => DB::table('permission_user')->where('user_id', $user->id)->count(),
                'role_rows' => DB::table('permission_role')->where('role_id', $editor->id)->count(),
            ];
        };
        $user->grantPermissionBySlug('missing');
        $observe();
        $user->grantPermission($p);
        $observe();
        $editor->grantPermission($p);
        $observe();
        $user->revokePermission($p);
        $observe();
        $editor->revokePermission($p);
        $observe();
        $user->grantPermission($p);
        $user->grantPermission($p);
        $observe();
        $data['revoked'] = $user->revokePermission($p);
        $editor->grantPermission($p);
        $editor->grantPermission($p);
        $data['duplicates'] = [$editor->can($p), $editor->can([$p]), $editor->can([]), $editor->canAtLeast([])];
        $observe();
        $editor->revokeAllPermissions();
        $editor->grantPermissionByResource('Posts');
        $user->grantPermissionBySlug(['update-posts', 'view-article']);
        $observe();
        $entity = new Permission;
        $entity->user_id = $user->id;
        $data['owns'][] = $user->owns($entity);
        $entity->user_id = 'id';
        $data['owns'][] = $user->owns($entity);
        $data['empty_scopes'] = [User::havingRoles([])->count(), User::havingRolesBySlugs([])->count()];
        $policy = Permission::create(['name' => 'posts.edit', 'slug' => PostPolicy::class.'@edit']);
        $data['policy'] = [
            $user->can($policy->name, [$user->id]),
            $user->can($policy->name, [$user->id + 1]),
            $user->can($policy->slug),
        ];
        $this->assertSame([true, false, false], $data['policy']);
        $this->assertCount(8, $data['states']);
        $this->assertSame(2, $data['revoked']);
        $this->assertSame(403, $data['any']['status']);

        $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)."\n";
        file_put_contents(__DIR__.'/../php.json', $json);
        $this->exportSqlite();
    }

    // Capture only the six Testbench tables, including the original DDL and pivot timestamps.
    private function exportSqlite(): void
    {
        $tables = ['users', 'roles', 'permissions', 'role_user', 'permission_user', 'permission_role'];
        $ddl = DB::table('sqlite_master')->whereIn('tbl_name', $tables)->whereNotNull('sql')
            ->orderBy('rowid')->pluck('sql');
        $pdo = DB::connection()->getPdo();
        foreach ($tables as $table) {
            foreach (DB::table($table)->orderBy('id')->get() as $row) {
                $values = array_map(fn ($value) => match (true) {
                    is_null($value) => 'NULL',
                    is_int($value) => (string) $value,
                    default => $pdo->quote($value),
                }, (array) $row);
                $ddl->push('insert into "'.$table.'" values ('.implode(', ', $values).')');
            }
        }
        file_put_contents(__DIR__.'/../laravel.sql', $ddl->implode(";\n").";\n");
    }
}

final class PostPolicy
{
    public function edit(User $user, int $owner): bool
    {
        return $user->id === $owner;
    }
}
