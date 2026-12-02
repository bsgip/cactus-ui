import { Link, Table } from '@radix-ui/themes';
import { Link as RouterLink } from 'react-router-dom';

import type { ProceduresResponse } from '../api/generated/types';
import { CategoryLabel } from './CategoryInfo';

function ProceduresTable({ data }: { data: ProceduresResponse }) {
  return (
    <Table.Root variant="surface">
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeaderCell>Test Procedure ID</Table.ColumnHeaderCell>
          <Table.ColumnHeaderCell>Description</Table.ColumnHeaderCell>
          <Table.ColumnHeaderCell>Category</Table.ColumnHeaderCell>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {data.procedures.length === 0 ? (
          <Table.Row>
            <Table.Cell colSpan={3} style={{ textAlign: 'center' }}>
              No procedures available.
            </Table.Cell>
          </Table.Row>
        ) : (
          data.procedures.map((procedure) => (
            <Table.Row key={procedure.test_procedure_id}>
              <Table.Cell>
                <Link asChild>
                  <RouterLink to={`/procedure/${procedure.test_procedure_id}`}>
                    {procedure.test_procedure_id}
                  </RouterLink>
                </Link>
              </Table.Cell>
              <Table.Cell>{procedure.description}</Table.Cell>
              <Table.Cell>
                <CategoryLabel category={procedure.category} />
              </Table.Cell>
            </Table.Row>
          ))
        )}
      </Table.Body>
    </Table.Root>
  );
}

export default ProceduresTable;
