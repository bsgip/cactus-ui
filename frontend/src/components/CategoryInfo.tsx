import { Flex } from '@radix-ui/themes';
import type { ReactNode } from 'react';
import { InfoPopover } from './InfoPopover';

const CATEGORY_INFO: Record<string, { title: string; label: string; body: ReactNode }> = {
  provisional: {
    title: 'Provisional tests',
    label: 'What are provisional tests?',
    body: (
      <>
        Provisional tests aren&apos;t required for CSIP-Aus compliance. They&apos;re drawn from
        real-world integration issues seen in the field, and we strongly recommend running them to
        catch problems before deployment.
      </>
    ),
  },
  'demand response': {
    title: 'Demand response tests',
    label: 'What are demand response tests?',
    body: (
      <>
        These tests (DR-A, DR-D, DR-G, DR-L) cover flexible demand reduction, which is separate from
        DOE and export/import management. At the time of writing, no flexible export, flexible
        import or emergency backstop requirement uses these features, so they aren&apos;t expected
        of OEMs implementing only DOE or emergency backstop.
      </>
    ),
  },
};

// Category name, plus an (i) explainer for categories that need one.
export function CategoryLabel({ category }: { category: string }) {
  const info = CATEGORY_INFO[category.toLowerCase()];
  if (!info) {
    return category;
  }
  return (
    <Flex gap="1" align="center">
      <span>{category}</span>
      <span onClick={(e) => e.preventDefault()}>
        <InfoPopover title={info.title} label={info.label}>
          {info.body}
        </InfoPopover>
      </span>
    </Flex>
  );
}
