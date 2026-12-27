import { redirect } from 'next/navigation';

export default async function KeysRedirectPage({
  params,
}: {
  params: Promise<{ org_slug?: string; orgSlug?: string; workspace_slug?: string; workspaceSlug?: string }>;
}) {
  const resolved = await params;
  const orgSlug = resolved?.orgSlug || resolved?.org_slug || 'acme-corp';
  const workspaceSlug = resolved?.workspaceSlug || resolved?.workspace_slug || 'prod';
  redirect(`/${orgSlug}/${workspaceSlug}/api-keys`);
}
