import { redirect } from 'next/navigation';

export default async function SettingsApiKeysRedirectPage({
  params,
}: {
  params: Promise<{ org_slug: string; workspace_slug: string }>;
}) {
  const { org_slug, workspace_slug } = await params;
  redirect(`/${org_slug}/${workspace_slug}/api-keys`);
}
